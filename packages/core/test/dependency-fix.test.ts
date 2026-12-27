import { createHash } from "node:crypto";
import fs from "node:fs";
import nodeHttp from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  DependencyFixError,
  FIX_ERROR_CODES,
  FIX_FAILURE_REASONS,
  FIX_FAILURE_STATUS,
  FIX_LOCKFILE_REASONS,
  FIX_HOSTED_GIT_HOSTS,
  FIX_MINIMUM_IN_MAJOR,
  FIX_MINIMUM_VERSIONS,
  FIX_PR_MAX_BYTES,
  FIX_SKIP_REASONS,
  FIX_ANCESTOR_FILES,
  FIX_MAX_RETARGETS,
  FIX_PLAN_STATEMENT,
  FIX_SET_ASIDE_STATEMENT,
  isNonPublicHost,
  keptOutputLines,
  ancestorFileProblem,
  chooseScratchBase,
  scratchCandidates,
  sharedAncestorProblem,
  FIX_TESTS_STATEMENT,
  enclosingWorkTrees,
  filterRepoNpmrc,
  fixDependencies,
  fixManagerArguments,
  fixPathEnv,
  isAdvisoryRecord,
  isRepoNpmrcKey,
  renderFixPlanText,
  renderFixPullRequest,
  renderFixResultText,
  type DependencyFixOptions,
  type FixResultDocument,
} from "../src/dependencyFix.js";
import {
  declaredNonRegistry,
  KEPT_ENTRY_MEMBERS,
  editManifestText,
  editWorkspaceOverrides,
  isExactNpmVersion,
  isFixableNpmName,
  isPackageSelector,
  isSemverRange,
  keepProjectEntryMembers,
  keepRootWorkspaces,
  nonRegistrySpec,
  readNpmLock,
  readPnpmLock,
  specAdmitting,
  workspacePatternProblem,
} from "../src/dependencyFixLock.js";
import { FIX_DIRECTORY_MARKER, markFixDirectory, sweepStaleFixDirectories } from "../src/external/cleanup.js";
import { UpstreamProxyError, probeTunnel, proxyTargetKey, startRegistryProxy, upstreamProxyOf, withoutProxyKeys, type RegistryProxy } from "../src/fixProxy.js";
import { IgnoreFileError, MAX_IGNORE_FILE_BYTES, loadIgnoreFile } from "../src/ignore.js";
import { inventory } from "../src/inventory.js";
import { recordsDigest } from "../src/lineSnapshot.js";
import { resetAllowedSensitiveRoots, validateAuditRoot } from "../src/pathJail.js";
import { dependencyUpgrades } from "../src/report.js";
import { loadRun } from "../src/runstore.js";
import { readFileBounded } from "../src/safeFs.js";
import { scanProject } from "../src/scan.js";
import { compareSemver, osvAnswerKey, runSca, type HttpClient } from "../src/sca.js";
import { CLI, REPO_ROOT } from "./helpers.js";

// Outside the checkout: these projects must not sit in a git work tree.
const temp = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "code-audit-fixtest-"));
// A temporary directory of this file alone: `fix --apply` works below
// os.tmpdir(), and the tests look there for what it left behind. In the
// shared one another process running the command would be seen too.
const sharedTmpdir = process.env.TMPDIR;
const sharedFixTmpdir = process.env.CODE_AUDIT_FIX_TMPDIR;
const privateTmpdir = path.join(temp, "tmp");
fs.mkdirSync(privateTmpdir);
process.env.TMPDIR = privateTmpdir;
// The directory the command works in is named: without that it chooses one
// under the cache directory of whoever runs the tests.
process.env.CODE_AUDIT_FIX_TMPDIR = privateTmpdir;
afterAll(() => {
  if (sharedTmpdir === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = sharedTmpdir;
  if (sharedFixTmpdir === undefined) delete process.env.CODE_AUDIT_FIX_TMPDIR;
  else process.env.CODE_AUDIT_FIX_TMPDIR = sharedFixTmpdir;
  fs.rmSync(temp, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// A stand-in for OSV.dev
// ---------------------------------------------------------------------------

interface Advisory {
  id: string;
  name: string;
  ecosystem?: string;
  introduced?: string;
  fixed?: string;
}

function osv(advisories: readonly Advisory[], calls: { count: number } = { count: 0 }): HttpClient {
  const affects = (advisory: Advisory, name: string, version: string): boolean =>
    advisory.name === name &&
    compareSemver(version, advisory.introduced ?? "0") >= 0 &&
    (advisory.fixed === undefined || !/^\d+\.\d+\.\d+$/.test(advisory.fixed) || compareSemver(version, advisory.fixed) < 0);
  return {
    async postJson(_url, body) {
      calls.count += 1;
      const queries = (body as { queries: Array<{ package: { name: string }; version: string }> }).queries;
      return {
        results: queries.map((query) => {
          const vulns = advisories.filter((advisory) => affects(advisory, query.package.name, query.version)).map((advisory) => ({ id: advisory.id }));
          return vulns.length > 0 ? { vulns } : {};
        }),
      };
    },
    async getJson(url) {
      const id = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
      const advisory = advisories.find((item) => item.id === id) as Advisory;
      return {
        id,
        summary: "Advisory text that must never reach the pull request <script>alert(1)</script>",
        affected: [
          {
            package: { name: advisory.name, ecosystem: advisory.ecosystem ?? "npm" },
            ranges: [{ type: "SEMVER", events: [{ introduced: advisory.introduced ?? "0" }, ...(advisory.fixed ? [{ fixed: advisory.fixed }] : [])] }],
          },
        ],
        database_specific: { severity: "HIGH" },
      };
    },
  };
}

const unreachable: HttpClient = {
  async postJson() {
    throw new Error("network down");
  },
  async getJson() {
    throw new Error("network down");
  },
};

// ---------------------------------------------------------------------------
// A stand-in for npm and pnpm
// ---------------------------------------------------------------------------

interface Control {
  version?: string;
  mode?: "fail" | "hang" | "extra-file" | "touch-manifest" | "format" | "git" | "eallow" | "say";
  /** With mode "say": what is printed before the exit with code 1. */
  says?: string;
  /** npm: a project entry outside the copy and a link to it, as for a `file:` directory dependency in registry metadata. */
  outside?: string;
  /** npm: a dependency spec recorded in the entry of alpha. */
  depSpec?: string;
  /** npm: another integrity hash for this package, its version unchanged. */
  rehash?: string;
  /** npm: another download URL (same host) for this package, its version unchanged. */
  rehost?: string;
  /** pnpm: what the snapshot of alpha records for a dependency `file-child`. */
  snapshotLink?: string;
  /** Ask the proxy of the environment for a tunnel to this `host:port` before anything else. */
  connect?: string;
  /** Send this to the tunnel and expect it back. */
  echo?: string;
  /** npm: move this untargeted package to this version. */
  moves?: Record<string, string>;
  /** Fail when one of these names is pinned. */
  failFor?: string[];
  /** A parent holds the package at this version unless an override says otherwise. */
  held?: Record<string, string>;
  /** Entries that come with a package version. */
  adds?: Array<{ when: string; name: string; version: string }>;
  /** Download host of the entries of a package. */
  hosts?: Record<string, string>;
  /** Download over plain http. */
  http?: boolean;
  /** npm: bytes added to the lockfile. */
  pad?: number;
  /** pnpm: settings written into the lockfile over the ones it has. */
  settings?: Record<string, unknown>;
}

interface LoggedRun {
  argv: string[];
  env: Record<string, string>;
  cwd: string;
  files: string[];
  manifest: string;
  workspace?: string;
  /** `.npmrc` of the working directory, when there is one. */
  npmrc?: string;
  /** `package.json` of every other directory of the copy, by its path. */
  manifests: Record<string, string>;
  /** The names in the directories of PATH. */
  pathEntries: string[];
  /** What starting `git` through PATH gave: its error code, or `started`. */
  git: string;
  /** `.npmrc` of the HOME the package manager is given, when there is one. */
  homeNpmrc?: string;
  /** The names in the directory above HOME: the working directory of the command. */
  scratchEntries: string[];
}

const YAML_MODULE = createRequire(import.meta.url).resolve("yaml");

const STUB_COMMON = `
const fs = require("fs");
const path = require("path");
const control = JSON.parse(fs.readFileSync(CONTROL, "utf8"));
const args = process.argv.slice(2);
if (args[0] === "--version") {
  // pnpm 9.15 does not answer when its HOME does not exist.
  if (!fs.existsSync(process.env.HOME) || !fs.existsSync(process.env.TMPDIR)) process.exit(3);
  fs.appendFileSync(LOG + ".version", "x");
  console.log(control.version || DEFAULT_VERSION);
  process.exit(0);
}
const files = [];
(function walk(dir, prefix) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? prefix + "/" + entry.name : entry.name;
    if (entry.isDirectory()) walk(path.join(dir, entry.name), rel); else files.push(rel);
  }
})(process.cwd(), "");
const manifest = JSON.parse(fs.readFileSync("package.json", "utf8"));
const manifests = Object.fromEntries(files.filter((file) => file.endsWith("/package.json")).map((file) => [file, fs.readFileSync(file, "utf8")]));
const pathEntries = (process.env.PATH || "").split(":").flatMap((dir) => { try { return fs.readdirSync(dir); } catch { return ["(unreadable)"]; } });
const gitRun = require("child_process").spawnSync("git", ["--version"], { encoding: "utf8" });
const git = gitRun.error ? gitRun.error.code : "started";
const homeNpmrc = fs.existsSync(path.join(process.env.HOME, ".npmrc")) ? fs.readFileSync(path.join(process.env.HOME, ".npmrc"), "utf8") : undefined;
const scratchEntries = fs.readdirSync(path.dirname(process.env.HOME)).sort();
fs.appendFileSync(LOG, JSON.stringify({ scratchEntries, homeNpmrc, pathEntries, git, argv: args, env: process.env, cwd: process.cwd(), files, manifests, manifest: fs.readFileSync("package.json", "utf8"), workspace: fs.existsSync("pnpm-workspace.yaml") ? fs.readFileSync("pnpm-workspace.yaml", "utf8") : undefined, npmrc: fs.existsSync(".npmrc") ? fs.readFileSync(".npmrc", "utf8") : undefined }) + "\\n");
if (control.connect) {
  // A tunnel through the proxy the environment names, the way a package manager asks for one.
  const script = 'const u=new URL(process.env.HTTPS_PROXY);const s=require("net").connect(Number(u.port),u.hostname,()=>s.write("CONNECT "+process.argv[1]+" HTTP/1.1\\\\r\\\\nHost: "+process.argv[1]+"\\\\r\\\\nProxy-Authorization: Basic "+Buffer.from(u.username+":"+u.password).toString("base64")+"\\\\r\\\\n\\\\r\\\\n"));let d="";let sent=false;s.on("data",(c)=>{d+=c;if(!sent&&d.includes("\\\\r\\\\n\\\\r\\\\n")){sent=true;if(process.argv[2]&&d.startsWith("HTTP/1.1 200")){s.write(process.argv[2]);}else{process.stdout.write(d.split("\\\\r\\\\n")[0]);s.destroy();}}else if(sent&&d.endsWith(process.argv[2])){process.stdout.write(d.split("\\\\r\\\\n")[0]+" echo "+d.slice(d.indexOf("\\\\r\\\\n\\\\r\\\\n")+4));s.destroy();}});s.on("error",(e)=>process.stdout.write("error "+e.code));setTimeout(()=>{process.stdout.write(" timeout");process.exit(0)},5000).unref();';
  const answer = require("child_process").spawnSync(process.execPath, ["-e", script, control.connect, control.echo || ""], { encoding: "utf8", env: process.env }).stdout;
  fs.appendFileSync(LOG + ".connect", answer + "\\n");
}
if (control.mode === "hang") { setInterval(() => {}, 1000); }
else {
if (control.mode === "fail") { process.stderr.write("npm error \\u001b[31mcode ERESOLVE\\u001b[0m\\nnpm error password=hunter2hunter2\\nnpm error proxy " + process.env.HTTPS_PROXY + "\\n"); process.exit(1); }
if (control.mode === "say") { process.stderr.write(control.says.split("<SCRATCH>").join(path.dirname(process.env.HOME)) + "\\n"); process.exit(1); }
if (control.mode === "eallow") { process.stderr.write("npm error code EALLOWFILE\\nnpm error Fetching packages of type \\"file\\" have been disabled\\n"); process.exit(1); }
if (control.mode === "git") { process.stderr.write("npm error code ENOENT\\nnpm error syscall spawn " + process.env.npm_config_git + "\\n"); process.exit(1); }
const host = (name) => (control.hosts && control.hosts[name]) || "registry.npmjs.org";
`;

const NPM_STUB = `${STUB_COMMON}
const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8"));
const deps = { ...(manifest.dependencies || {}), ...(manifest.devDependencies || {}) };
const overrides = manifest.overrides || {};
if ((control.failFor || []).some((name) => Object.keys(overrides).some((key) => key.startsWith(name + "@")))) { process.stderr.write("npm error notarget\\n"); process.exit(1); }
const move = (entry, name, version) => { entry.version = version; entry.resolved = (control.http ? "http://" : "https://") + host(name) + "/" + name + "/-/" + name + "-" + version + ".tgz"; entry.integrity = "sha512-" + version; };
for (const [key, entry] of Object.entries(lock.packages)) {
  if (!key.startsWith("node_modules/")) continue;
  const name = key.slice(key.lastIndexOf("node_modules/") + 13);
  // A selector matches the range that is asked for, so it still applies after the move.
  const selector = Object.keys(overrides).find((item) => item.startsWith(name + "@"));
  if (selector) { move(entry, name, overrides[selector]); continue; }
  const spec = deps[name];
  if (key === "node_modules/" + name && spec && /^\\d/.test(spec) && spec !== entry.version) { move(entry, name, spec); continue; }
  const held = control.held && control.held[name];
  if (held && entry.version !== held) move(entry, name, held);
}
for (const add of control.adds || []) {
  const at = add.when.lastIndexOf("@");
  const present = Object.entries(lock.packages).some(([key, entry]) => key.endsWith("node_modules/" + add.when.slice(0, at)) && entry.version === add.when.slice(at + 1));
  if (present) lock.packages["node_modules/" + add.name] = { version: add.version, resolved: "https://" + host(add.name) + "/" + add.name + "/-/" + add.name + "-" + add.version + ".tgz", integrity: "sha512-new" };
  else delete lock.packages["node_modules/" + add.name];
}
if (manifest.dependencies) lock.packages[""].dependencies = manifest.dependencies;
if (manifest.devDependencies) lock.packages[""].devDependencies = manifest.devDependencies;
// npm records these members of the manifest it is given in the entry of the project.
for (const member of ["license", "bin", "engines", "funding", "os", "cpu"]) { if (manifest[member]) lock.packages[""][member] = manifest[member]; else delete lock.packages[""][member]; }
for (const [name, version] of Object.entries(control.moves || {})) if (lock.packages["node_modules/" + name]) move(lock.packages["node_modules/" + name], name, version);
if (control.outside) { lock.packages[control.outside] = { name: "secretpkg", version: "1.0.0" }; lock.packages["node_modules/file-child"] = { resolved: control.outside, link: true }; }
if (control.depSpec) lock.packages["node_modules/alpha"].dependencies = { ...(lock.packages["node_modules/alpha"].dependencies || {}), "file-child": control.depSpec };
if (control.rehash) lock.packages["node_modules/" + control.rehash].integrity = "sha512-another";
if (control.rehost) lock.packages["node_modules/" + control.rehost].resolved += "#again";
// npm records the workspaces member of the manifest it is given.
if (manifest.workspaces) lock.packages[""].workspaces = manifest.workspaces;
if (control.mode === "format") lock.lockfileVersion = 2;
// npm computes this from the scripts of the manifest it is given.
if (!manifest.scripts) delete lock.packages[""].hasInstallScript;
if (control.pad) lock.packages["node_modules/alpha"].padding = "x".repeat(control.pad);
fs.writeFileSync("package-lock.json", JSON.stringify(lock, null, 2) + "\\n");
if (control.mode === "extra-file") fs.writeFileSync("postinstall-output.txt", "x");
if (control.mode === "touch-manifest") fs.writeFileSync("package.json", JSON.stringify({ ...manifest, added: true }));
}
`;

const PNPM_STUB = `${STUB_COMMON}
const yaml = require(${JSON.stringify(YAML_MODULE)});
const lock = yaml.parse(fs.readFileSync("pnpm-lock.yaml", "utf8"));
const workspace = fs.existsSync("pnpm-workspace.yaml") ? yaml.parse(fs.readFileSync("pnpm-workspace.yaml", "utf8")) || {} : {};
const overrides = { ...((manifest.pnpm || {}).overrides || {}), ...(workspace.overrides || {}) };
const rename = (name, from, to) => {
  for (const section of ["packages", "snapshots"]) {
    const value = lock[section][name + "@" + from];
    if (value === undefined) continue;
    delete lock[section][name + "@" + from];
    lock[section][name + "@" + to] = value;
  }
  for (const importer of Object.values(lock.importers)) for (const section of ["dependencies", "devDependencies"]) {
    const dep = (importer[section] || {})[name];
    if (dep && dep.version === from) dep.version = to;
  }
  for (const snapshot of Object.values(lock.snapshots)) if ((snapshot.dependencies || {})[name] === from) snapshot.dependencies[name] = to;
};
for (const key of Object.keys(lock.packages)) {
  const at = key.indexOf("@", 1);
  const name = key.slice(0, at);
  const version = key.slice(at + 1);
  const selector = Object.keys(overrides).find((item) => item.startsWith(name + "@"));
  if (selector) { if (version !== overrides[selector]) rename(name, version, overrides[selector]); continue; }
  const held = control.held && control.held[name];
  if (held && version !== held) rename(name, version, held);
}
for (const [name, dep] of Object.entries(lock.importers["."].dependencies || {})) {
  const forced = Object.keys(overrides).find((item) => item.startsWith(name + "@"));
  dep.specifier = forced ? overrides[forced] : manifest.dependencies[name];
  if (/^\\d/.test(manifest.dependencies[name]) && dep.version !== manifest.dependencies[name]) rename(name, dep.version, manifest.dependencies[name]);
}
if (control.snapshotLink) for (const [key, snapshot] of Object.entries(lock.snapshots)) if (key.startsWith("alpha@")) snapshot.dependencies = { ...(snapshot.dependencies || {}), "file-child": control.snapshotLink };
if (Object.keys(overrides).length > 0) lock.overrides = overrides; else delete lock.overrides;
if (control.settings) lock.settings = { ...lock.settings, ...control.settings };
const ordered = { lockfileVersion: lock.lockfileVersion, settings: lock.settings, ...(lock.overrides ? { overrides: lock.overrides } : {}), importers: lock.importers, packages: lock.packages, snapshots: lock.snapshots };
fs.writeFileSync("pnpm-lock.yaml", yaml.stringify(ordered));
}
`;

let stubCounter = 0;
function stubManager(
  manager: "npm" | "pnpm",
  control: Control = {},
): { dir: string; pathEnv: string; runs: () => LoggedRun[]; probes: () => number; set: (next: Control) => void; connects: () => string[] } {
  stubCounter += 1;
  const dir = path.join(temp, `bin${stubCounter}`);
  fs.mkdirSync(dir);
  const controlFile = path.join(dir, "control.json");
  const log = path.join(dir, "log.jsonl");
  fs.writeFileSync(controlFile, JSON.stringify(control));
  const header = `#!${process.execPath}\nconst CONTROL = ${JSON.stringify(controlFile)};\nconst LOG = ${JSON.stringify(log)};\nconst DEFAULT_VERSION = ${JSON.stringify(manager === "npm" ? "10.9.0" : "11.2.0")};\n`;
  fs.writeFileSync(path.join(dir, manager), header + (manager === "npm" ? NPM_STUB : PNPM_STUB), { mode: 0o755 });
  return {
    dir,
    probes: () => (fs.existsSync(`${log}.version`) ? fs.readFileSync(`${log}.version`, "utf8").length : 0),
    pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
    runs: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as LoggedRun) : []),
    set: (next) => fs.writeFileSync(controlFile, JSON.stringify(next)),
    // The answers of the proxy to `control.connect`, one per run that lived to see it.
    connects: () => (fs.existsSync(`${log}.connect`) ? fs.readFileSync(`${log}.connect`, "utf8").split("\n").filter(Boolean) : []),
  };
}

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

let projectCounter = 0;
function write(root: string, relative: string, content: string): void {
  const target = path.join(root, relative);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
}

const MANIFEST = `{
  "name": "fixture-app",
  "version": "1.0.0",
  "packageManager": "npm@99.0.0",
  "scripts": {
    "preinstall": "node -e \\"require('fs').writeFileSync('MARKER','x')\\""
  },
  "dependencies": {
    "alpha": "^1.2.0",
    "gamma": "2.0.0",
    "delta": "~3.1.0"
  }
}
`;

function npmLock(
  entries: Record<string, { version: string; resolved?: string; link?: boolean }>,
  version = 3,
  root: Record<string, unknown> = { dependencies: JSON.parse(MANIFEST).dependencies },
): string {
  const packages: Record<string, unknown> = {
    "": { name: "fixture-app", version: "1.0.0", ...root },
  };
  for (const [name, entry] of Object.entries(entries)) {
    packages[`node_modules/${name}`] = {
      version: entry.version,
      resolved: entry.resolved ?? `https://registry.npmjs.org/${name}/-/${name}-${entry.version}.tgz`,
      integrity: `sha512-${entry.version}`,
      ...(name === "alpha" ? { dependencies: { beta: "^1.0.0" } } : {}),
    };
  }
  return `${JSON.stringify({ name: "fixture-app", version: "1.0.0", lockfileVersion: version, requires: true, packages }, null, 2)}\n`;
}

/** alpha (direct, patch), beta (transitive, minor), gamma (direct, major only), delta (direct, minor outside its `~` range). */
const ENTRIES = { alpha: { version: "1.2.0" }, beta: { version: "1.0.0" }, gamma: { version: "2.0.0" }, delta: { version: "3.1.0" } };
const ADVISORIES: Advisory[] = [
  { id: "GHSA-aaaa-aaaa-0001", name: "alpha", fixed: "1.2.5" },
  { id: "GHSA-aaaa-aaaa-0002", name: "alpha", fixed: "1.2.3" },
  { id: "GHSA-bbbb-bbbb-0001", name: "beta", fixed: "1.1.0" },
  { id: "GHSA-cccc-cccc-0001", name: "gamma", fixed: "3.0.0" },
  { id: "GHSA-dddd-dddd-0001", name: "delta", fixed: "3.2.0" },
];

function npmProject(files: Record<string, string> = {}): string {
  projectCounter += 1;
  const root = path.join(temp, `p${projectCounter}`);
  const all = { "package.json": MANIFEST, "package-lock.json": npmLock(ENTRIES), ...files };
  for (const [name, content] of Object.entries(all)) write(root, name, content);
  return root;
}

async function scanned(root: string, http: HttpClient, extra: Partial<Parameters<typeof scanProject>[0]> = {}) {
  return scanProject({ root, engines: ["builtin"], noBaseline: true, http, ...extra });
}

function tree(root: string): Record<string, string> {
  const result: Record<string, string> = {};
  const walk = (dir: string, prefix: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (relative === ".audit" || relative === ".git") continue;
      if (entry.isDirectory()) walk(path.join(dir, entry.name), relative);
      else if (entry.isSymbolicLink()) result[relative] = `-> ${fs.readlinkSync(path.join(dir, entry.name))}`;
      else result[relative] = fs.readFileSync(path.join(dir, entry.name), "utf8");
    }
  };
  walk(root, "");
  return result;
}

function leftovers(): string[] {
  return fs.readdirSync(fs.realpathSync(os.tmpdir())).filter((name) => /^code-audit-fix-/.test(name));
}

async function refusal(run: string, options: DependencyFixOptions): Promise<DependencyFixError> {
  try {
    await fixDependencies(run, { apply: true, ...options });
  } catch (error) {
    if (error instanceof DependencyFixError) return error;
    throw error;
  }
  throw new Error("fix --apply was not refused");
}

/** Rewrite findings.json of a run the way someone who can write the run directory can, digest included. */
function forgeRun(run: { runId: string; runDir: string }, root: string, mutate: (findings: Array<Record<string, unknown>>) => void): void {
  const file = path.join(run.runDir, "findings.json");
  const document = JSON.parse(fs.readFileSync(file, "utf8"));
  mutate(document.findings);
  fs.writeFileSync(file, JSON.stringify(document));
  const runFile = path.join(run.runDir, "run.json");
  const record = JSON.parse(fs.readFileSync(runFile, "utf8"));
  const loaded = loadRun(run.runId, { root });
  record.integrity.records = recordsDigest([...loaded.findings, ...loaded.hotspots]);
  fs.writeFileSync(runFile, JSON.stringify(record));
}

function gitIn(root: string): (...args: string[]) => void {
  return (...args) => {
    const result = spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" });
    if (result.status !== 0) throw new Error(result.stderr);
  };
}

const PROXY_ENV_NAMES = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "npm_config_proxy", "npm_config_https_proxy", "pnpm_config_proxy", "pnpm_config_http_proxy", "pnpm_config_https_proxy"];
/** Every variable the package manager is started with. */
const CHILD_ENV_NAMES = [
  "COREPACK_ENABLE_AUTO_PIN",
  "COREPACK_ENABLE_NETWORK",
  "COREPACK_ENABLE_PROJECT_SPEC",
  "HOME",
  "LANG",
  "NO_UPDATE_NOTIFIER",
  "PATH",
  "TMPDIR",
  "USERPROFILE",
  "npm_config_git",
  "npm_config_noproxy",
  "pnpm_config_noproxy",
  ...PROXY_ENV_NAMES,
];

const NPM_ONLY_ENV_NAMES = ["npm_config_allow_git", "npm_config_allow_remote", "npm_config_allow_file", "npm_config_allow_directory"];
const PNPM_ONLY_ENV_NAMES = ["npm_config_block_exotic_subdeps", "pnpm_config_block_exotic_subdeps", "npm_config_update_notifier", "pnpm_config_update_notifier"];

function statusOf(result: FixResultDocument | undefined): Record<string, string> {
  return Object.fromEntries((result?.lockfiles ?? []).flatMap((lock) => lock.packages.map((pkg) => [pkg.package, pkg.failure ? `${pkg.status}:${pkg.failure}` : `${pkg.status}:${pkg.how}`])));
}

// ---------------------------------------------------------------------------

describe("the pieces", () => {
  it("accepts only npm names and exact versions that cannot be read as anything else", () => {
    expect(["lodash", "@scope/pkg", "a.b-c_d"].map(isFixableNpmName)).toEqual([true, true, true]);
    expect(["--registry=http://evil.example", "-x", "a b", "a@1", "../x", "@scope/../x", "a\nb", ""].map(isFixableNpmName)).toEqual(Array(8).fill(false));
    expect(["1.2.3", "0.0.1", "1.2.3-rc.1"].map(isExactNpmVersion)).toEqual([true, true, true]);
    expect(["^1.2.3", "1.2", "1.2.3 || 2", "--tag=x", "1.2.3\n", "latest", "01.2.3"].map(isExactNpmVersion)).toEqual(Array(7).fill(false));
  });

  it("keeps a declared range that admits the target and raises one that does not, with its operator", () => {
    expect(specAdmitting("^1.2.0", "1.2.5")).toBe("^1.2.0");
    expect(specAdmitting("^1.2.0", "1.9.0")).toBe("^1.2.0");
    expect(specAdmitting("~1.2.0", "1.2.5")).toBe("~1.2.0");
    expect(specAdmitting("~1.2.0", "1.3.0")).toBe("~1.3.0");
    expect(specAdmitting("1.2.0", "1.2.5")).toBe("1.2.5");
    expect(specAdmitting("=1.2.0", "1.2.5")).toBe("=1.2.5");
    expect(specAdmitting("^0.2.0", "0.2.5")).toBe("^0.2.0");
    // Forms that are not read are left alone.
    for (const spec of [">=1.0.0 <2", "1.x", "*", "latest", "workspace:*", "npm:other@1.0.0", "catalog:"]) expect(specAdmitting(spec, "1.2.5")).toBe(spec);
  });

  it("edits a package.json as text and leaves every other byte alone", () => {
    const text = '{\n\t"name": "x",\n\t"dependencies": {\n\t\t"b": "^1.0.0",\n\t\t"a":   "1.0.0"\n\t},\n\t"private": true\n}\n';
    const edited = editManifestText(text, [
      { path: ["dependencies"], key: "a", value: "1.0.1" },
      { path: ["overrides"], key: "c@1.0.0", value: "1.0.2" },
      { path: ["pnpm", "overrides"], key: "d@2.0.0", value: "2.0.1" },
    ]) as string;
    expect(edited).toBe(
      '{\n\t"name": "x",\n\t"dependencies": {\n\t\t"b": "^1.0.0",\n\t\t"a":   "1.0.1"\n\t},\n\t"private": true,\n\t"overrides": {\n\t\t"c@1.0.0": "1.0.2"\n\t},\n\t"pnpm": {\n\t\t"overrides": {\n\t\t\t"d@2.0.0": "2.0.1"\n\t\t}\n\t}\n}\n',
    );
    expect(editManifestText('{"dependencies":{}}', [{ path: ["dependencies"], key: "a", value: "1.0.0" }])).toContain('"a": "1.0.0"');
    // Not a string member, duplicate keys that disagree, not JSON: no edit.
    expect(editManifestText('{"dependencies": {"a": {"x": 1}}}', [{ path: ["dependencies"], key: "a", value: "1" }])).toBeUndefined();
    expect(editManifestText("not json", [{ path: [], key: "a", value: "1" }])).toBeUndefined();
    // A member on the path that is not an object: no second key of the same name is written.
    expect(editManifestText('{"name":"a","overrides":"x"}', [{ path: ["overrides"], key: "q@1.0.0", value: "1.0.1" }])).toBeUndefined();
    expect(editManifestText('{"name":"a","dependencies":[]}', [{ path: ["dependencies"], key: "q", value: "1.0.1" }])).toBeUndefined();
    expect(editManifestText('{"pnpm":{"overrides":null}}', [{ path: ["pnpm", "overrides"], key: "q@1.0.0", value: "1.0.1" }])).toBeUndefined();
    expect(editManifestText('{"pnpm":{}}', [{ path: ["pnpm", "overrides"], key: "q@1.0.0", value: "1.0.1" }])).toBe('{"pnpm":{\n  "overrides": {\n    "q@1.0.0": "1.0.1"\n  }\n}}');
    expect(editManifestText('{"a": "x\\"}", "b": "1"}', [{ path: [], key: "b", value: "2" }])).toBe('{"a": "x\\"}", "b": "2"}');
  });

  it("reads where lockfile entries come from", () => {
    const lock = readNpmLock(
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { a: "^1.0.0", g: "github:user/repo", w: "*" } },
          "packages/w": { name: "w", version: "1.0.0" },
          "node_modules/w": { resolved: "packages/w", link: true },
          "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" },
          "node_modules/g": { version: "1.0.0", resolved: "git+ssh://git@github.com/user/repo.git#abc" },
          "node_modules/l": { resolved: "../outside", link: true },
        },
      }),
    );
    expect(lock.projectDirs).toEqual(["", "packages/w"]);
    expect(lock.entries.map((entry) => `${entry.name}:${entry.source}`)).toEqual(["a:registry", "g:git", "l:path"]);
    expect(lock.nonRegistry).toEqual(["g (git)", "l (local path)"]);
    expect(lock.direct.find((item) => item.name === "a")).toMatchObject({ manifest: "package.json", spec: "^1.0.0", resolved: "1.0.0" });
    expect(readNpmLock(JSON.stringify({ lockfileVersion: 1, dependencies: {} })).unsupported).toMatch(/lockfileVersion 1/);
    expect(readNpmLock(JSON.stringify({ lockfileVersion: 3, packages: { "../up": {} } })).unsupported).toMatch(/outside the project/);
    expect(readPnpmLock("lockfileVersion: '6.0'\npackages: {}\n").unsupported).toMatch(/version 9.0 is supported/);
    const pnpm = readPnpmLock(
      "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0(peer@1.0.0)\n      t:\n        specifier: https://example.com/t.tgz\n        version: https://example.com/t.tgz\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n  t@https://example.com/t.tgz:\n    resolution: {tarball: https://example.com/t.tgz}\nsnapshots: {}\n",
    );
    expect(pnpm.direct[0]).toMatchObject({ name: "a", spec: "^1.0.0", resolved: "1.0.0" });
    expect(pnpm.nonRegistry).toEqual(["t (tarball URL)"]);
  });

  it("starts the package manager with a fixed argument list", () => {
    expect(fixManagerArguments("npm", "2")).toEqual(["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--prefix=.", "--lockfile-version=2"]);
    expect(fixManagerArguments("npm", "3; rm -rf /").pop()).toBe("--lockfile-version=3");
    expect(fixManagerArguments("pnpm", "9.0")).toEqual(["install", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile", "--no-frozen-lockfile"]);
    // pnpm: the first versions that ask every host through their proxy (9.15.4, 10.0.0 and 10.1.0 connect to a git host directly).
    expect(FIX_MINIMUM_VERSIONS).toEqual({ npm: "9.0.0", pnpm: "9.15.5" });
    expect(FIX_MINIMUM_IN_MAJOR).toEqual({ npm: {}, pnpm: { 10: "10.2.0" } });
  });
});

describe("the plan", () => {
  it("lists what a patch or minor upgrade fixes, and everything else with a reason code; starts nothing", async () => {
    const root = npmProject({
      "package-lock.json": npmLock({
        ...ENTRIES,
        omega: { version: "1.0.0" },
        zeta: { version: "0.4.0" },
        theta: { version: "1.0.0" },
        evil: { version: "1.0.0" },
        kappa: { version: "1.0.0", resolved: "git+ssh://git@github.com/user/kappa.git#0123456" },
        sigma: { version: "1.0.0" },
      }),
      "legacy/package.json": '{"name":"legacy","version":"1.0.0"}\n',
      "legacy/package-lock.json": JSON.stringify({ name: "legacy", lockfileVersion: 1, dependencies: { alpha: { version: "1.2.0" } } }),
      "requirements.txt": "requests==2.19.0\n",
      ".code-audit-ignore": "version: 1\nignore:\n  - advisory: GHSA-ssss-ssss-0001\n    reason: not reachable in this project\n",
    });
    const stub = stubManager("npm");
    const http = osv([
      ...ADVISORIES,
      { id: "GHSA-oooo-oooo-0001", name: "omega" },
      { id: "GHSA-zzzz-zzzz-0001", name: "zeta", fixed: "0.5.0" },
      { id: "GHSA-tttt-tttt-0001", name: "theta", fixed: "1.0.1.2" },
      { id: "MAL-2026-0001", name: "evil" },
      { id: "GHSA-kkkk-kkkk-0001", name: "kappa", fixed: "1.0.1" },
      { id: "GHSA-ssss-ssss-0001", name: "sigma", fixed: "1.0.1" },
      { id: "GHSA-rrrr-rrrr-0001", name: "requests", ecosystem: "PyPI", fixed: "2.20.0" },
    ]);
    const run = await scanned(root, http);
    const before = tree(root);
    const outcome = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(outcome.exitCode).toBe(0);
    expect(outcome.result).toBeUndefined();
    expect(stub.runs()).toEqual([]);
    expect(tree(root)).toEqual(before);
    expect(fs.existsSync(path.join(run.runDir, "fix-result.json"))).toBe(false);
    expect(outcome.plan.lockfiles).toHaveLength(1);
    expect(outcome.plan.lockfiles[0]).toMatchObject({ file: "package-lock.json", manager: "npm", lockfileVersion: "3" });
    expect(outcome.plan.lockfiles[0]?.packages.map((pkg) => [pkg.package, pkg.installed, pkg.target, pkg.kind, pkg.relation, pkg.closes.map((item) => item.id), pkg.leavesOpen])).toEqual(
      expect.arrayContaining([
        ["alpha", "1.2.0", "1.2.5", "patch", "direct", ["GHSA-aaaa-aaaa-0001", "GHSA-aaaa-aaaa-0002"], []],
        ["beta", "1.0.0", "1.1.0", "minor", "transitive", ["GHSA-bbbb-bbbb-0001"], []],
        ["delta", "3.1.0", "3.2.0", "minor", "direct", ["GHSA-dddd-dddd-0001"], []],
      ]),
    );
    expect(outcome.plan.lockfiles[0]?.packages).toHaveLength(3);
    // Malicious packages first.
    expect(outcome.plan.skipped[0]).toMatchObject({ package: "evil", reason: "malicious-package" });
    expect(Object.fromEntries(outcome.plan.skipped.map((item) => [`${item.file}:${item.package}`, item.reason]))).toEqual({
      "package-lock.json:evil": "malicious-package",
      "package-lock.json:gamma": "major-upgrade",
      "package-lock.json:zeta": "possibly-breaking",
      "package-lock.json:theta": "unknown-size",
      "package-lock.json:omega": "no-known-fix",
      "package-lock.json:kappa": "non-registry-source",
      "package-lock.json:sigma": "suppressed",
      "legacy/package-lock.json:alpha": "unsupported-lockfile",
      "requirements.txt:requests": "unsupported-ecosystem",
    });
    expect(outcome.plan.skipped.find((item) => item.package === "gamma")?.needs).toBe("3.0.0");
    for (const item of outcome.plan.skipped) expect(FIX_SKIP_REASONS[item.reason]).toBeTruthy();
    // The same data and rules as the report: where its recommendation is inside the limit, the target is that version.
    const upgrades = dependencyUpgrades(loadRun(run.runId, { root }).findings);
    for (const pkg of outcome.plan.lockfiles[0]?.packages ?? []) {
      const recommended = upgrades.find((item) => item.package === pkg.package && item.file === "package-lock.json")?.recommended;
      expect([pkg.package, recommended?.version, recommended?.kind]).toEqual([pkg.package, pkg.target, pkg.kind]);
    }
    const text = renderFixPlanText(outcome.plan).join("\n");
    expect(text.indexOf("Malicious packages")).toBe(0);
    expect(text).toContain("alpha 1.2.0 -> 1.2.5  patch, direct; closes 2");
    expect(text).toContain("gamma@2.0.0  major-upgrade (nearest fix 3.0.0)");
    // --apply is refused for the lockfile as a whole: a git dependency.
    const refused = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(refused.code).toBe("NON_REGISTRY");
    expect(refused.message).toContain("kappa (git)");
    expect(stub.runs()).toEqual([]);
  });

  it("does not plan a package whose name could be read as an option, and a version the lockfile no longer holds", async () => {
    const root = npmProject();
    const run = await scanned(root, osv(ADVISORIES));
    // The run files rewritten by someone who can also rewrite the digest.
    const file = path.join(run.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(file, "utf8"));
    for (const finding of document.findings) {
      if (finding.package === "beta") finding.package = "--registry=http://evil.example";
      if (finding.package === "delta") finding.installedVersion = "3.0.9";
    }
    fs.writeFileSync(file, JSON.stringify(document));
    const runFile = path.join(run.runDir, "run.json");
    const record = JSON.parse(fs.readFileSync(runFile, "utf8"));
    const loaded = loadRun(run.runId, { root });
    record.integrity.records = recordsDigest([...loaded.findings, ...loaded.hotspots]);
    fs.writeFileSync(runFile, JSON.stringify(record));
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http: osv(ADVISORIES) });
    expect(outcome.plan.skipped.map((item) => [item.package, item.reason])).toEqual(
      expect.arrayContaining([
        ["--registry=http://evil.example", "invalid-package-name"],
        ["delta", "not-in-lockfile"],
      ]),
    );
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile" });
    // Neither a name nor a version is ever an argument.
    expect(stub.runs().length).toBeGreaterThan(0);
    for (const call of stub.runs()) {
      expect(call.argv).toEqual(fixManagerArguments("npm", "3"));
      expect(call.manifest).not.toContain("evil.example");
    }
  });
});

describe("--apply is refused before anything runs", () => {
  async function prepared(extra: Partial<Parameters<typeof scanProject>[0]> = {}, files: Record<string, string> = {}) {
    const root = npmProject(files);
    const http = osv(ADVISORIES);
    const run = await scanned(root, http, extra);
    const stub = stubManager("npm");
    return { root, run, stub, http, before: tree(root) };
  }

  it("for a run scanned with --untrusted, while the plan stays available", async () => {
    const { root, run, stub, http, before } = await prepared({ untrusted: true });
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http })).code).toBe("UNTRUSTED_RUN");
    const plan = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(plan.plan.lockfiles[0]?.packages.length).toBe(3);
    expect(plan.notices.join("\n")).toContain("--untrusted");
    expect(stub.runs()).toEqual([]);
    expect(tree(root)).toEqual(before);
  });

  it("on pull request events", async () => {
    const { root, run, stub, http, before } = await prepared();
    for (const event of ["pull_request", "pull_request_target"]) {
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, env: { GITHUB_EVENT_NAME: event, PATH: stub.pathEnv } });
      expect([event, error.code]).toEqual([event, "PULL_REQUEST_EVENT"]);
    }
    expect(stub.runs()).toEqual([]);
    expect(tree(root)).toEqual(before);
  });

  it("when the run files are not what the scan wrote", async () => {
    const { root, run, stub, http } = await prepared();
    const file = path.join(run.runDir, "findings.json");
    fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace(/"installedVersion": "1\.2\.0"/g, '"installedVersion": "1.2.1"'));
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("RUN_FILES");
    expect(error.message).toContain("run-files-modified");
    expect(stub.runs()).toEqual([]);
  });

  it("when the lockfile or a manifest is not what the scan read", async () => {
    for (const file of ["package-lock.json", "package.json"]) {
      const { root, run, stub, http } = await prepared();
      fs.appendFileSync(path.join(root, file), "\n");
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([file, error.code]).toEqual([file, "FILES_CHANGED"]);
      expect(error.message).toContain(file);
      expect(stub.runs()).toEqual([]);
    }
  });

  it("when a file it would write has uncommitted changes", async () => {
    const root = npmProject();
    const git = (...args: string[]): void => {
      const result = spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" });
      if (result.status !== 0) throw new Error(result.stderr);
    };
    git("init", "-q");
    git("add", "package.json", "package-lock.json");
    git("commit", "-q", "-m", "init");
    const http = osv(ADVISORIES);
    const stub = stubManager("npm");
    fs.appendFileSync(path.join(root, "package-lock.json"), "\n");
    const dirty = await scanned(root, http);
    const error = await refusal(dirty.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("UNCOMMITTED");
    expect(error.message).toContain("package-lock.json");
    expect(stub.runs()).toEqual([]);
    // Committed: it runs, and the run directory in the work tree does not count as a change.
    git("commit", "-q", "-am", "newline");
    const clean = await scanned(root, http);
    const outcome = await fixDependencies(clean.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(outcome.notices.join("\n")).not.toContain("not a git work tree");
    expect(statusOf(outcome.result)).toMatchObject({ alpha: "changed:lockfile" });
  });

  it("when the lockfile has git, tarball or path dependencies", async () => {
    for (const [resolved, label] of [
      ["git+https://github.com/user/x.git#abc", "git"],
      ["file:../x", "local path"],
    ] as const) {
      const { root, run, stub, http } = await prepared({}, { "package-lock.json": npmLock({ ...ENTRIES, extra: { version: "1.0.0", resolved } }) });
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([label, error.code]).toEqual([label, "NON_REGISTRY"]);
      expect(error.message).toContain(`extra (${label})`);
      expect(stub.runs()).toEqual([]);
    }
  });

  it("when the package manager is missing, too old, a Corepack shim, or rewrites the lockfile format", async () => {
    const { root, run, stub, http, before } = await prepared();
    const empty = path.join(temp, "empty-bin");
    fs.mkdirSync(empty, { recursive: true });
    expect((await refusal(run.runId, { root, pathEnv: empty, http })).code).toBe("MANAGER_MISSING");
    stub.set({ version: "8.19.4" });
    const old = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(old.code).toBe("MANAGER_TOO_OLD");
    expect(old.message).toContain("npm 8.19.4 is below the minimum 9.0.0");
    // Only `--version` ran, outside any copy of the project.
    expect(stub.runs()).toEqual([]);
    const shim = path.join(temp, "shim-bin");
    fs.mkdirSync(path.join(shim, "corepack", "shims"), { recursive: true });
    fs.mkdirSync(path.join(shim, "bin"));
    fs.writeFileSync(path.join(shim, "corepack", "shims", "npm"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    fs.symlinkSync(path.join(shim, "corepack", "shims", "npm"), path.join(shim, "bin", "npm"));
    expect((await refusal(run.runId, { root, pathEnv: path.join(shim, "bin"), http })).code).toBe("MANAGER_COREPACK");
    stub.set({ mode: "format" });
    const format = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(format.code).toBe("LOCKFILE_FORMAT");
    expect(tree(root)).toEqual(before);
    expect(leftovers()).toEqual([]);
  });

  it("when --npmrc points inside the audited root, or both registry options are given", async () => {
    const { root, run, stub, http } = await prepared({}, { "config/npmrc": "registry=https://evil.example/\n" });
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, npmrc: path.join(root, "config/npmrc") })).code).toBe("NPMRC_INSIDE_ROOT");
    const link = path.join(temp, "npmrc-link");
    fs.rmSync(link, { force: true });
    fs.symlinkSync(path.join(root, "config/npmrc"), link);
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, npmrc: link })).code).toBe("NPMRC_INSIDE_ROOT");
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, npmrc: path.join(temp, "missing-npmrc") })).code).toBe("NPMRC");
    const outside = path.join(temp, "operator-npmrc");
    fs.writeFileSync(outside, "registry=https://registry.npmjs.org/\n");
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, npmrc: outside, useRepoNpmrc: true })).code).toBe("INVALID_ARGUMENT");
    expect(stub.runs()).toEqual([]);
  });

  it("when a manifest is reached through a symbolic link", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const outside = path.join(temp, "outside-manifest.json");
    fs.writeFileSync(outside, MANIFEST);
    fs.rmSync(path.join(root, "package.json"));
    fs.symlinkSync(outside, path.join(root, "package.json"));
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("UNSAFE_PATH");
    // Worded like every other refusal.
    expect(error.message).toMatch(/^fix --apply is refused: package\.json: .* \[UNSAFE_PATH\]$/);
    expect(stub.runs()).toEqual([]);
  });
});

describe("--apply", () => {
  it("runs the package manager on a copy with only the files resolution needs, no token and no repository configuration", async () => {
    const root = npmProject({
      ".npmrc": "registry=https://evil.example/\nscript-shell=/tmp/evil\n",
      ".pnpmfile.cjs": "throw new Error('ran')\n",
      ".yarnrc.yml": "yarnPath: ./evil.cjs\n",
      "patches/alpha.patch": "x\n",
      "src/index.js": "module.exports = 1\n",
      "node_modules/alpha/package.json": '{"name":"alpha","version":"1.2.0","scripts":{"postinstall":"exit 1"}}\n',
    });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const before = tree(root);
    const saved = { ...process.env };
    process.env.GH_TOKEN = "gh-token-value";
    process.env.NPM_TOKEN = "npm-token-value";
    process.env.GITHUB_TOKEN = "github-token-value";
    process.env.NODE_OPTIONS_TEST_MARKER = "marker";
    let outcome;
    try {
      outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    } finally {
      process.env = saved;
    }
    expect(outcome.exitCode).toBe(0);
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
    const calls = stub.runs();
    expect(calls).toHaveLength(2);
    const scratch = fs.realpathSync(os.tmpdir());
    for (const call of calls) {
      expect(call.argv).toEqual(["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", "--prefix=.", "--lockfile-version=3"]);
      expect(call.files.sort()).toEqual(["package-lock.json", "package.json"]);
      expect(call.cwd.startsWith(path.join(scratch, "code-audit-fix-"))).toBe(true);
      expect(call.cwd.startsWith(root)).toBe(false);
      const copied = JSON.parse(call.manifest);
      expect(copied.scripts).toBeUndefined();
      expect(copied.packageManager).toBeUndefined();
      // npm also gets its switches against git, URL, tarball-file and directory dependencies.
      expect(Object.keys(call.env).filter((name) => name !== "__CF_USER_TEXT_ENCODING").sort()).toEqual([...CHILD_ENV_NAMES, ...NPM_ONLY_ENV_NAMES].sort());
      for (const name of NPM_ONLY_ENV_NAMES) expect(call.env[name]).toBe("none");
      expect(JSON.stringify(call.env)).not.toMatch(/token-value|marker/);
      expect(call.env.HOME?.startsWith(path.join(scratch, "code-audit-fix-"))).toBe(true);
      // The whole PATH is one directory of the tool: a link to node, and nothing else. No git and no ssh
      // (a git dependency fails to resolve), and no `ps`, which pnpm asks for when it ends with an error.
      expect(call.env.PATH).toBe(path.join(path.dirname(call.env.HOME ?? ""), "bin"));
      expect(call.pathEntries).toEqual(["node"]);
      expect(call.git).toBe("ENOENT");
      // The working directory of the command carries the marker the sweep asks for.
      expect(call.scratchEntries).toEqual([".code-audit-fix", "bin", "home", "probe", "tmp", call.cwd.split(path.sep).find((part) => part.startsWith("work-"))].sort());
      expect(call.env.npm_config_git).toBe(path.join(call.env.PATH ?? "", "git-is-not-available-to-the-package-manager"));
      // One way out: the proxy of this command, on the loopback interface, with the token of this run.
      for (const name of PROXY_ENV_NAMES) expect(call.env[name]).toMatch(/^http:\/\/code-audit:[0-9a-f]{48}@127\.0\.0\.1:\d+$/);
      expect(new Set(PROXY_ENV_NAMES.map((name) => call.env[name])).size).toBe(1);
      expect(call.env.NO_PROXY ?? call.env.no_proxy).toBeUndefined();
    }
    // Pinned first, then released: the declared ranges decide what stays.
    expect(JSON.parse(calls[0]?.manifest ?? "{}")).toMatchObject({
      dependencies: { alpha: "1.2.5", delta: "3.2.0" },
      overrides: { "alpha@1.2.0": "1.2.5", "beta@1.0.0": "1.1.0", "delta@3.1.0": "3.2.0" },
    });
    expect(JSON.parse(calls[1]?.manifest ?? "{}")).toMatchObject({ dependencies: { alpha: "^1.2.0", delta: "~3.2.0", gamma: "2.0.0" } });
    expect(JSON.parse(calls[1]?.manifest ?? "{}").overrides).toBeUndefined();
    // The project: the lockfile and the one range that had to rise, nothing else, and no install script ran.
    const after = tree(root);
    expect(Object.keys(after).filter((file) => after[file] !== before[file])).toEqual(["package-lock.json", "package.json"]);
    expect(Object.keys(after)).toEqual(Object.keys(before));
    expect(after["package.json"]).toBe(MANIFEST.replace('"delta": "~3.1.0"', '"delta": "~3.2.0"'));
    const lock = JSON.parse(after["package-lock.json"] ?? "{}");
    expect(Object.fromEntries(Object.entries(lock.packages).filter(([key]) => key).map(([key, value]) => [key.slice(13), (value as { version: string }).version]))).toEqual({
      alpha: "1.2.5",
      beta: "1.1.0",
      gamma: "2.0.0",
      delta: "3.2.0",
    });
    expect(lock.packages[""].dependencies.delta).toBe("~3.2.0");
    expect(fs.existsSync(path.join(root, "MARKER"))).toBe(false);
    expect(leftovers()).toEqual([]);
    // The result files.
    expect(outcome.resultFiles.map((file) => path.basename(file))).toEqual(["fix-result.json", "fix-pr.md"]);
    const result = JSON.parse(fs.readFileSync(path.join(run.runDir, "fix-result.json"), "utf8")) as FixResultDocument;
    expect(result).toMatchObject({
      schemaVersion: 1,
      runId: run.runId,
      options: { allowOverrides: false, registryConfiguration: "none", upstreamProxy: "none" },
      checks: { advisoriesGone: true, nothingNew: true, registry: true, onlyPlannedFiles: true, onlyRegistryHosts: true, untargetedSteps: true, projectTestsRun: false },
      summary: { targeted: 3, changed: 3, notChanged: 0 },
      statement: FIX_TESTS_STATEMENT,
      exitCode: 0,
    });
    expect(result.lockfiles[0]).toMatchObject({ manager: "npm", managerVersion: "10.9.0", registryHosts: ["registry.npmjs.org"], filesChanged: ["package-lock.json", "package.json"], overrides: [] });
    expect(result.lockfiles[0]?.commands.map((command) => [command.argv[0], command.stage, command.exitCode])).toEqual([
      ["npm", "pin", 0],
      ["npm", "release", 0],
    ]);
    expect(result.skipped.map((item) => [item.package, item.reason])).toEqual([["gamma", "major-upgrade"]]);
    expect(JSON.stringify(result)).not.toMatch(/token-value/);
    const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(pr).toContain(FIX_TESTS_STATEMENT);
    expect(pr).toContain("Tests of the project: not run by code-audit.");
    expect(pr).toContain("`npm install --package-lock-only --ignore-scripts --no-audit --no-fund --no-update-notifier --prefix=. --lockfile-version=3`");
    expect(pr).toContain("| `alpha` | `1.2.0` | `1.2.5` | patch | direct | lockfile only, inside the declared ranges | `GHSA-aaaa-aaaa-0001` (high), `GHSA-aaaa-aaaa-0002` (high) | `package-lock.json` |");
    expect(pr).toContain("| `gamma` | `2.0.0` | the nearest fixed version is a major upgrade");
    expect(pr).toContain("Registry configuration: none. The repository's `.npmrc` was not used.");
    expect(pr).toContain("Overrides were not allowed.");
    expect(pr).not.toContain("### Overrides added");
    // Nothing a third party wrote as prose.
    expect(pr).not.toMatch(/Advisory text|script>/);
    expect(renderFixResultText(result).join("\n")).toContain("Targeted 3: changed 3, not changed 0");
    // The same run again: it was applied, and its result files are left as they are.
    const resultBytes = fs.readFileSync(path.join(run.runDir, "fix-result.json"), "utf8");
    const again = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(again.code).toBe("ALREADY_APPLIED");
    expect(again.message).toMatch(/\[ALREADY_APPLIED\]$/);
    expect(fs.readFileSync(path.join(run.runDir, "fix-result.json"), "utf8")).toBe(resultBytes);
    expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toBe(pr);
    expect(stub.runs()).toHaveLength(2);
    // The plan is still printed: the lockfile no longer holds those versions.
    const planAgain = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(planAgain.plan.lockfiles).toEqual([]);
    expect(planAgain.plan.skipped.filter((item) => item.reason === "not-in-lockfile").map((item) => item.package).sort()).toEqual(["alpha", "beta", "delta"]);
  });

  it("takes the registry lines of an operator file, or of the repository's .npmrc only when allowed", async () => {
    const operator = path.join(temp, "operator.npmrc");
    fs.writeFileSync(operator, "registry=https://npm.corp.example/\n//npm.corp.example/:_authToken=${NPM_TOKEN}\n");
    const files = { ".npmrc": "registry=https://mirror.example/npm/\nscript-shell=/tmp/evil\npnpmfile=evil.cjs\n@corp:registry=https://corp.example/\n" };
    const http = osv(ADVISORIES);
    {
      const root = npmProject(files);
      const run = await scanned(root, http);
      const stub = stubManager("npm", { hosts: { alpha: "npm.corp.example", beta: "npm.corp.example", delta: "npm.corp.example" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator });
      expect(outcome.result?.lockfiles[0]?.registryHosts).toEqual(["npm.corp.example"]);
      expect(outcome.result?.options.registryConfiguration).toBe("operator-npmrc");
      expect(outcome.exitCode).toBe(0);
      expect(stub.runs()[0]?.files.sort()).toEqual(["package-lock.json", "package.json"]);
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("a file the operator named with `--npmrc`");
    }
    {
      const root = npmProject(files);
      const run = await scanned(root, http);
      const stub = stubManager("npm", { hosts: { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, useRepoNpmrc: true });
      expect(outcome.result?.lockfiles[0]?.registryHosts).toEqual(["corp.example", "mirror.example"]);
      expect(outcome.exitCode).toBe(0);
      expect(stub.runs()[0]?.files.sort()).toEqual([".npmrc", "package-lock.json", "package.json"]);
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("**the repository's own `.npmrc` was allowed with `--use-repo-npmrc`**");
    }
    {
      // Without either, an entry from another host is not accepted.
      const root = npmProject(files);
      const run = await scanned(root, http);
      const before = tree(root);
      const stub = stubManager("npm", { hosts: { beta: "mirror.example" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "rejected:foreign-registry", delta: "changed:manifest" });
      expect(outcome.exitCode).toBe(1);
      expect(outcome.result?.checks.registry).toBe(false);
      const after = tree(root);
      expect(after["package-lock.json"]).not.toBe(before["package-lock.json"]);
      expect(after["package-lock.json"]).not.toContain("mirror.example");
      expect(after["package-lock.json"]).toContain('"version": "1.0.0"');
    }
  });

  it("reports still-affected when a parent holds the package, writes the rest, and exits 1", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { held: { beta: "1.0.0" } });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "still-affected:still-affected", delta: "changed:manifest" });
    expect(outcome.exitCode).toBe(1);
    expect(outcome.result?.checks.advisoriesGone).toBe(false);
    expect(outcome.result?.summary).toMatchObject({ targeted: 3, changed: 2, notChanged: 1 });
    const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
    expect(lock.packages["node_modules/beta"].version).toBe("1.0.0");
    expect(lock.packages["node_modules/alpha"].version).toBe("1.2.5");
    // The same run again still targets beta: refused, the first one wrote to the project.
    expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http })).code).toBe("ALREADY_APPLIED");
    const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(pr).toContain("### Targeted, not changed");
    expect(pr).toContain("Upgrading the direct dependency that brings it in is not done by this version");
    expect(FIX_FAILURE_REASONS["still-affected"]).toContain("another dependency holds it");
    // First all three, then the two that passed.
    expect(stub.runs()).toHaveLength(4);
  });

  it("with --allow-overrides forces a transitive package with an override, listed under its own heading", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { held: { beta: "1.0.0" } });
    const outcome = await fixDependencies(run.runId, { root, apply: true, allowOverrides: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:override", delta: "changed:manifest" });
    expect(outcome.exitCode).toBe(0);
    expect(outcome.result?.lockfiles[0]?.overrides).toEqual([{ package: "beta", selector: "beta@1.0.0", version: "1.1.0", file: "package.json" }]);
    const manifest = fs.readFileSync(path.join(root, "package.json"), "utf8");
    expect(manifest).toBe(
      MANIFEST.replace('"delta": "~3.1.0"', '"delta": "~3.2.0"').replace('"delta": "~3.2.0"\n  }\n}', '"delta": "~3.2.0"\n  },\n  "overrides": {\n    "beta@1.0.0": "1.1.0"\n  }\n}'),
    );
    expect(JSON.parse(manifest).packageManager).toBe("npm@99.0.0");
    const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(pr).toContain("### Overrides added");
    expect(pr).toContain("| `beta` | `beta@1.0.0` | `1.1.0` | `package.json` |");
    expect(pr).toContain("Overrides were allowed (`--allow-overrides`).");
    // A direct dependency is never overridden: it stays still-affected.
    const second = npmProject();
    const secondRun = await scanned(second, http);
    const held = stubManager("npm", { held: { beta: "1.0.0" } });
    fs.writeFileSync(path.join(second, "unrelated.txt"), "x");
    const plain = await fixDependencies(secondRun.runId, { root: second, apply: true, pathEnv: held.pathEnv, http });
    expect(statusOf(plain.result).beta).toBe("still-affected:still-affected");
    expect(fs.readFileSync(path.join(second, "package.json"), "utf8")).not.toContain("overrides");
  });

  it("rejects a change that brings a new advisory or a malicious package, and retargets when the target itself has one", async () => {
    const base = [...ADVISORIES, { id: "GHSA-nnnn-nnnn-0001", name: "newdep", fixed: "9.9.9" }, { id: "MAL-2026-0002", name: "badpkg" }];
    {
      const root = npmProject();
      const http = osv(base);
      const run = await scanned(root, http);
      const stub = stubManager("npm", { adds: [{ when: "beta@1.1.0", name: "newdep", version: "1.0.0" }] });
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      // The new package belongs to no targeted one: each is tried on its own.
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "rejected:new-advisory", delta: "changed:manifest" });
      expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "beta")).toMatchObject({ failurePackage: "newdep" });
      expect(outcome.exitCode).toBe(1);
      expect(outcome.result?.checks.nothingNew).toBe(false);
      expect(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).not.toContain("newdep");
      expect(tree(root)["package-lock.json"]).not.toBe(before["package-lock.json"]);
    }
    {
      const root = npmProject();
      const http = osv(base);
      const run = await scanned(root, http);
      const stub = stubManager("npm", { adds: [{ when: "alpha@1.2.5", name: "badpkg", version: "1.0.0" }] });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:malicious-package", beta: "changed:lockfile" });
      expect(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).not.toContain("badpkg");
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("a package the change would bring, as malicious (`badpkg`, `MAL-2026-0002`)");
    }
    {
      // The target has an advisory of its own that the next patch fixes.
      const root = npmProject();
      const http = osv([...ADVISORIES, { id: "GHSA-aaaa-aaaa-0009", name: "alpha", introduced: "1.2.5", fixed: "1.2.6" }]);
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "changed:lockfile" });
      expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ target: "1.2.6", plannedTarget: "1.2.5", resolved: ["1.2.6"] });
      expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/alpha"].version).toBe("1.2.6");
    }
    {
      // ... or one whose fix is a major step: rejected.
      const root = npmProject();
      const http = osv([...ADVISORIES, { id: "GHSA-aaaa-aaaa-0009", name: "alpha", introduced: "1.2.5", fixed: "2.0.0" }]);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:new-advisory", beta: "changed:lockfile" });
      expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")?.failureAdvisory).toBe("GHSA-aaaa-aaaa-0009");
    }
  });

  it("rejects everything when the package manager changes a file other than the lockfile", async () => {
    for (const mode of ["extra-file", "touch-manifest"] as const) {
      const root = npmProject();
      const http = osv(ADVISORIES);
      const run = await scanned(root, http);
      const stub = stubManager("npm", { mode });
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect([mode, statusOf(outcome.result)]).toEqual([mode, { alpha: "rejected:unexpected-change", beta: "rejected:unexpected-change", delta: "rejected:unexpected-change" }]);
      expect(outcome.exitCode).toBe(1);
      expect(outcome.result?.checks.onlyPlannedFiles).toBe(false);
      expect(tree(root)).toEqual(before);
      expect(outcome.result?.lockfiles[0]?.filesChanged).toEqual([]);
    }
  });

  it("leaves the working tree byte-identical when the package manager fails or hangs, and escapes its output", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { mode: "fail" });
    const before = tree(root);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "conflict:resolution-failed", beta: "conflict:resolution-failed", delta: "conflict:resolution-failed" });
    expect(outcome.exitCode).toBe(1);
    expect(tree(root)).toEqual(before);
    const output = outcome.result?.lockfiles[0]?.packages[0]?.output ?? [];
    expect(output.join("\n")).toContain("ERESOLVE");
    expect(output.join("\n")).not.toMatch(/\u001b/);
    expect(output.join("\n")).not.toContain("hunter2hunter2");
    expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).not.toMatch(/\u001b/);
    // Bounded: one run for all, then one per package.
    expect(stub.runs()).toHaveLength(4);
    expect(leftovers()).toEqual([]);

    const slowRoot = npmProject();
    const slowRun = await scanned(slowRoot, http);
    const slow = stubManager("npm", { mode: "hang" });
    const slowBefore = tree(slowRoot);
    const started = Date.now();
    const hung = await fixDependencies(slowRun.runId, { root: slowRoot, apply: true, pathEnv: slow.pathEnv, http, timeoutMs: 300 });
    expect(Date.now() - started).toBeLessThan(25_000);
    // One run hit the time limit: no package is tried again on its own.
    expect(Object.values(statusOf(hung.result))).toEqual(Array(3).fill("conflict:timed-out"));
    expect(hung.result?.lockfiles[0]?.commands.map((command) => [command.stage, command.timedOut])).toEqual([["pin", true]]);
    expect(slow.runs()).toHaveLength(1);
    expect(FIX_FAILURE_REASONS["timed-out"]).toContain("time limit");
    expect(tree(slowRoot)).toEqual(slowBefore);
    expect(leftovers()).toEqual([]);
  });

  it("falls back to one package at a time and writes the partial result", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { failFor: ["delta"] });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "conflict:resolution-failed" });
    expect(outcome.exitCode).toBe(1);
    const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
    expect([lock.packages["node_modules/alpha"].version, lock.packages["node_modules/beta"].version, lock.packages["node_modules/delta"].version]).toEqual(["1.2.5", "1.1.0", "3.1.0"]);
    expect(fs.readFileSync(path.join(root, "package.json"), "utf8")).toBe(MANIFEST);
    expect(outcome.result?.lockfiles[0]?.filesChanged).toEqual(["package-lock.json"]);
  });

  it("writes nothing when OSV.dev cannot be reached for the check", async () => {
    const root = npmProject();
    const run = await scanned(root, osv(ADVISORIES));
    const stub = stubManager("npm");
    const before = tree(root);
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http: unreachable });
    expect(error.code).toBe("OSV_UNREACHABLE");
    expect(tree(root)).toEqual(before);
    expect(fs.existsSync(path.join(run.runDir, "fix-result.json"))).toBe(false);
    expect(leftovers()).toEqual([]);
  });

  it("restores the files already written when a write fails", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const before = tree(root);
    const written: string[] = [];
    const error = await refusal(run.runId, {
      root,
      pathEnv: stub.pathEnv,
      http,
      writeFile: (file, data) => {
        if (written.length === 1) throw new Error("disk full");
        fs.writeFileSync(file, data);
        written.push(path.basename(file));
      },
    });
    expect(error.code).toBe("WRITE_FAILED");
    expect(error.message).toContain("were restored");
    expect(written).toHaveLength(1);
    expect(tree(root)).toEqual(before);
    expect(fs.existsSync(path.join(run.runDir, "fix-result.json"))).toBe(false);
    // A file that changed while the fix was prepared is not overwritten either.
    const racing = stubManager("npm");
    const raceRoot = npmProject();
    const raceRun = await scanned(raceRoot, http);
    const calls = { count: 0 };
    const racingHttp = osv(ADVISORIES, calls);
    const slowHttp: HttpClient = {
      postJson: async (url, body, options) => {
        fs.writeFileSync(path.join(raceRoot, "package-lock.json"), "{}\n");
        return racingHttp.postJson(url, body, options);
      },
      getJson: (url, options) => racingHttp.getJson(url, options),
    };
    const race = await refusal(raceRun.runId, { root: raceRoot, pathEnv: racing.pathEnv, http: slowHttp });
    expect(race.code).toBe("FILE_CHANGED");
    expect(fs.readFileSync(path.join(raceRoot, "package-lock.json"), "utf8")).toBe("{}\n");
    expect(fs.readFileSync(path.join(raceRoot, "package.json"), "utf8")).toBe(MANIFEST);
  });

  it("has nothing to do for a run without fixable packages, and says so in the result", async () => {
    const root = npmProject();
    const http = osv([{ id: "GHSA-cccc-cccc-0001", name: "gamma", fixed: "3.0.0" }]);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(outcome.exitCode).toBe(0);
    expect(stub.runs()).toEqual([]);
    expect(outcome.result?.summary).toEqual({ targeted: 0, changed: 0, notChanged: 0, listed: 1 });
    expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("No package manager was started");
  });
});

const PNPM_LOCK_TEXT = [
  "lockfileVersion: '9.0'",
  "",
  "settings:",
  "  autoInstallPeers: true",
  "  excludeLinksFromLockfile: false",
  "",
  "importers:",
  "",
  "  .:",
  "    dependencies:",
  "      alpha:",
  "        specifier: ^1.2.0",
  "        version: 1.2.0",
  "      delta:",
  "        specifier: 3.1.0",
  "        version: 3.1.0",
  "",
  "packages:",
  "",
  "  alpha@1.2.0:",
  "    resolution: {integrity: sha512-a}",
  "",
  "  beta@1.0.0:",
  "    resolution: {integrity: sha512-b}",
  "",
  "  delta@3.1.0:",
  "    resolution: {integrity: sha512-d}",
  "",
  "snapshots:",
  "",
  "  alpha@1.2.0:",
  "    dependencies:",
  "      beta: 1.0.0",
  "",
  "  beta@1.0.0: {}",
  "",
  "  delta@3.1.0: {}",
  "",
].join("\n");

describe("pnpm", () => {
  const PNPM_MANIFEST = '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "packageManager": "pnpm@99.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "3.1.0"\n  }\n}\n';
  const PNPM_LOCK = PNPM_LOCK_TEXT;

  function pnpmProject(files: Record<string, string> = {}): string {
    projectCounter += 1;
    const root = path.join(temp, `p${projectCounter}`);
    for (const [name, content] of Object.entries({ "package.json": PNPM_MANIFEST, "pnpm-lock.yaml": PNPM_LOCK, ...files })) write(root, name, content);
    return root;
  }

  it("pins through pnpm-workspace.yaml with pnpm 11 and copies only a filtered workspace file", async () => {
    const root = pnpmProject({
      "pnpm-workspace.yaml": "packages:\n  - .\npnpmfile: evil.cjs\nconfigDependencies:\n  evil-config: 1.0.0\nautoInstallPeers: true\n",
    });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("pnpm");
    const before = tree(root);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
    expect(outcome.exitCode).toBe(0);
    const calls = stub.runs();
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.argv).toEqual(["install", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile", "--no-frozen-lockfile"]);
      expect(call.files.sort()).toEqual(["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"]);
      expect(call.workspace).not.toMatch(/pnpmfile|configDependencies|evil/);
      expect(call.workspace).toContain("autoInstallPeers: true");
      expect(JSON.parse(call.manifest).packageManager).toBeUndefined();
    }
    expect(calls[0]?.workspace).toContain("alpha@1.2.0: 1.2.5");
    expect(calls[1]?.workspace).not.toContain("overrides");
    const after = tree(root);
    expect(Object.keys(after).filter((file) => after[file] !== before[file])).toEqual(["package.json", "pnpm-lock.yaml"]);
    expect(after["package.json"]).toBe(PNPM_MANIFEST.replace('"delta": "3.1.0"', '"delta": "3.2.0"'));
    expect(after["pnpm-lock.yaml"]).toMatch(/alpha@1\.2\.5:[\s\S]*beta@1\.1\.0:[\s\S]*delta@3\.2\.0:/);
    expect(after["pnpm-lock.yaml"]).not.toContain("overrides");
    expect(outcome.result?.lockfiles[0]).toMatchObject({ manager: "pnpm", managerVersion: "11.2.0", lockfileVersion: "9.0" });
  });

  it("pins through package.json with pnpm 9 and 10, and adds an allowed override where that version reads it", async () => {
    const http = osv(ADVISORIES);
    {
      const root = pnpmProject();
      const run = await scanned(root, http);
      const stub = stubManager("pnpm", { version: "9.15.5", held: { beta: "1.0.0" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, allowOverrides: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:override", delta: "changed:manifest" });
      // The copy has a workspace file of the tool also when the project has none: pnpm looks no further up.
      expect(stub.runs()[0]?.files.sort()).toEqual(["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"]);
      for (const call of stub.runs()) {
        expect(call.workspace).toBe("packages:\n  - .\n");
        // pnpm gets its own switches, and none of npm's: no exotic dependency below the project, no update banner.
        expect(Object.keys(call.env).filter((name) => name !== "__CF_USER_TEXT_ENCODING").sort()).toEqual([...CHILD_ENV_NAMES, ...PNPM_ONLY_ENV_NAMES].sort());
        expect(PNPM_ONLY_ENV_NAMES.map((name) => call.env[name])).toEqual(["true", "true", "false", "false"]);
      }
      expect(JSON.parse(stub.runs()[0]?.manifest ?? "{}").pnpm.overrides).toMatchObject({ "beta@1.0.0": "1.1.0" });
      expect(JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"))).toMatchObject({ packageManager: "pnpm@99.0.0", pnpm: { overrides: { "beta@1.0.0": "1.1.0" } } });
      expect(fs.existsSync(path.join(root, "pnpm-workspace.yaml"))).toBe(false);
    }
    {
      const root = pnpmProject({ "pnpm-workspace.yaml": "# the workspace\npackages:\n  - .\n" });
      const run = await scanned(root, http);
      const stub = stubManager("pnpm", { held: { beta: "1.0.0" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, allowOverrides: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result).beta).toBe("changed:override");
      expect(outcome.result?.lockfiles[0]?.overrides).toEqual([{ package: "beta", selector: "beta@1.0.0", version: "1.1.0", file: "pnpm-workspace.yaml" }]);
      // The text of the file, and the lines of the override after it.
      expect(fs.readFileSync(path.join(root, "pnpm-workspace.yaml"), "utf8")).toBe("# the workspace\npackages:\n  - .\noverrides:\n  'beta@1.0.0': 1.1.0\n");
      expect(fs.readFileSync(path.join(root, "package.json"), "utf8")).not.toContain("overrides");
    }
  });

  it("refuses an old pnpm, a lockfile it would not write, and patched dependencies", async () => {
    const http = osv(ADVISORIES);
    const root = pnpmProject();
    const run = await scanned(root, http);
    expect((await refusal(run.runId, { root, pathEnv: stubManager("pnpm", { version: "8.15.9" }).pathEnv, http })).code).toBe("MANAGER_TOO_OLD");
    // The versions whose git resolver does not ask its proxy: refused, in the 9 line and in the 10 line.
    for (const version of ["9.0.0", "9.15.4", "10.0.0", "10.1.0"]) {
      const old = await refusal(run.runId, { root, pathEnv: stubManager("pnpm", { version }).pathEnv, http });
      expect([version, old.code]).toEqual([version, "MANAGER_TOO_OLD"]);
    }
    expect((await refusal(run.runId, { root, pathEnv: stubManager("pnpm", { version: "10.1.0" }).pathEnv, http })).message).toContain("is below 10.2.0, the first pnpm 10 that asks every host through its proxy");
    for (const version of ["9.15.5", "10.2.0"]) {
      const fresh = pnpmProject();
      const freshRun = await scanned(fresh, http);
      expect([version, (await fixDependencies(freshRun.runId, { root: fresh, apply: true, pathEnv: stubManager("pnpm", { version }).pathEnv, http })).result?.lockfiles[0]?.managerVersion]).toEqual([version, version]);
    }
    const old = pnpmProject({ "pnpm-lock.yaml": PNPM_LOCK.replace("'9.0'", "'6.0'") });
    const oldRun = await scanned(old, http);
    const plan = await fixDependencies(oldRun.runId, { root: old });
    expect(plan.plan.lockfiles).toEqual([]);
    expect(new Set(plan.plan.skipped.map((item) => item.reason))).toEqual(new Set(["unsupported-lockfile"]));
    const patched = pnpmProject({ "pnpm-workspace.yaml": "packages:\n  - .\npatchedDependencies:\n  alpha@1.2.0: patches/alpha.patch\n" });
    const patchedRun = await scanned(patched, http);
    const stub = stubManager("pnpm");
    expect((await refusal(patchedRun.runId, { root: patched, pathEnv: stub.pathEnv, http })).code).toBe("PATCHED_DEPENDENCIES");
    expect(stub.runs()).toEqual([]);
  });

  it("refuses a project with a pnpmfile, and writes nothing when pnpm wrote other settings into the lockfile", async () => {
    const http = osv(ADVISORIES);
    for (const files of [
      { ".pnpmfile.cjs": "module.exports = { hooks: { readPackage: (pkg) => pkg } }\n" },
      { "pnpm-lock.yaml": PNPM_LOCK.replace("importers:", "pnpmfileChecksum: sha256-abc\n\nimporters:") },
    ]) {
      const root = pnpmProject(files);
      const run = await scanned(root, http);
      const stub = stubManager("pnpm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([Object.keys(files)[0], error.code]).toEqual([Object.keys(files)[0], "PNPMFILE"]);
      expect([stub.probes(), stub.runs()]).toEqual([0, []]);
      expect(tree(root)).toEqual(before);
    }
    // `.npmrc` of the project said auto-install-peers=false; the copy has no `.npmrc`.
    const root = pnpmProject({ "pnpm-lock.yaml": PNPM_LOCK.replace("autoInstallPeers: true", "autoInstallPeers: false") });
    const run = await scanned(root, http);
    const stub = stubManager("pnpm", { settings: { autoInstallPeers: true } });
    const before = tree(root);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "rejected:settings-changed", beta: "rejected:settings-changed", delta: "rejected:settings-changed" });
    expect(outcome.exitCode).toBe(1);
    expect(tree(root)).toEqual(before);
    // The same for every package: one run, not one per package.
    expect(stub.runs()).toHaveLength(2);
  });

  it("names the importer directories of the lockfile as the workspace, never a pattern of the repository", async () => {
    const http = osv(ADVISORIES);
    const lock = PNPM_LOCK.replace("        version: 3.1.0\n", "        version: 3.1.0\n\n  packages/w: {}\n");
    const files = { "pnpm-lock.yaml": lock, "packages/w/package.json": '{\n  "name": "w",\n  "version": "1.0.0",\n  "workspaces": ["../../elsewhere"]\n}\n' };
    const root = pnpmProject({ ...files, "packages/w/package.json": '{\n  "name": "w",\n  "version": "1.0.0",\n  "workspaces": ["sub/*"]\n}\n', "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n  - '!**/test/**'\nautoInstallPeers: true\n" });
    const run = await scanned(root, http);
    const stub = stubManager("pnpm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(outcome.exitCode).toBe(0);
    expect(stub.runs().length).toBe(2);
    for (const call of stub.runs()) {
      const workspace = createRequire(import.meta.url)("yaml").parse(call.workspace ?? "") as Record<string, unknown>;
      expect(workspace.packages).toEqual(["packages/w"]);
      expect(workspace.autoInstallPeers).toBe(true);
      expect(call.files.sort()).toEqual(["package.json", "packages/w/package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"]);
      // pnpm does not read `workspaces` of a package.json: no copy has it.
      expect(JSON.parse(call.manifests["packages/w/package.json"] ?? "{}")).toEqual({ name: "w", version: "1.0.0" });
    }
    // The file of the project keeps its patterns.
    expect(fs.readFileSync(path.join(root, "pnpm-workspace.yaml"), "utf8")).toContain("'packages/*'");
    // A pattern that is absolute or leaves the project: refused, nothing started.
    for (const [workspace, files2] of [
      ["packages:\n  - /abs/dir/*\n", {}],
      ["packages:\n  - packages/*\n  - ../outside/*\n", {}],
      ["packages:\n  - packages/*\n  - '!../x'\n", {}],
      ["packages: packages/*\n", {}],
      ["packages:\n  - packages/*\n", files],
    ] as const) {
      const refused = pnpmProject({ "pnpm-lock.yaml": lock, "packages/w/package.json": '{"name":"w","version":"1.0.0"}\n', ...files2, "pnpm-workspace.yaml": workspace });
      const refusedRun = await scanned(refused, http);
      const refusedStub = stubManager("pnpm");
      const before = tree(refused);
      const error = await refusal(refusedRun.runId, { root: refused, pathEnv: refusedStub.pathEnv, http });
      expect([workspace, error.code]).toEqual([workspace, "WORKSPACE_PATTERN"]);
      expect([refusedStub.probes(), refusedStub.runs()]).toEqual([0, []]);
      expect(tree(refused)).toEqual(before);
    }
  });

  it("refuses a git dependency that only pnpm-workspace.yaml names", async () => {
    const http = osv(ADVISORIES);
    for (const workspace of ["overrides:\n  beta: github:user/beta\n", "catalog:\n  beta: git+https://example.invalid/beta.git\n", "packageExtensions:\n  alpha:\n    dependencies:\n      extra: file:../extra\n"]) {
      const root = pnpmProject({ "pnpm-workspace.yaml": `packages:\n  - .\n${workspace}` });
      const run = await scanned(root, http);
      const stub = stubManager("pnpm");
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([workspace, error.code]).toEqual([workspace, "NON_REGISTRY"]);
      expect(error.message).toContain("in pnpm-workspace.yaml");
      expect([stub.probes(), stub.runs()]).toEqual([0, []]);
    }
  });
});

describe("--apply does not take the run's word for it", () => {
  // The planned target of alpha (1.2.5) has an advisory of its own whose fix is a major step.
  const WITH_TARGET_ADVISORY: Advisory[] = [...ADVISORIES, { id: "GHSA-aaaa-aaaa-0009", name: "alpha", introduced: "1.2.5", fixed: "2.0.0" }];

  it("compares with a fresh query of the original lockfile: an identifier added to the run does not hide a new advisory", async () => {
    const root = npmProject();
    const http = osv(WITH_TARGET_ADVISORY);
    const run = await scanned(root, http);
    forgeRun(run, root, (findings) => {
      for (const finding of findings) {
        if (finding.package === "alpha") finding.aliases = [...((finding.aliases as string[] | undefined) ?? []), "GHSA-aaaa-aaaa-0009"];
      }
    });
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "rejected:new-advisory", beta: "changed:lockfile", delta: "changed:manifest" });
    expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")?.failureAdvisory).toBe("GHSA-aaaa-aaaa-0009");
    expect(outcome.result?.checks.nothingNew).toBe(false);
    expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/alpha"].version).toBe("1.2.0");
  });

  it("does not let the run say that a malicious package was there before", async () => {
    const root = npmProject();
    const http = osv([...ADVISORIES, { id: "MAL-2026-0002", name: "badpkg" }]);
    const run = await scanned(root, http);
    forgeRun(run, root, (findings) => {
      const template = findings.find((finding) => finding.package === "gamma") as Record<string, unknown>;
      findings.push({ ...template, id: "forged-1", fingerprint: "f".repeat(64), package: "badpkg", installedVersion: "1.0.0", advisoryId: "MAL-2026-0002", ruleId: "MAL-2026-0002", aliases: ["MAL-2026-0002"] });
    });
    const stub = stubManager("npm", { adds: [{ when: "alpha@1.2.5", name: "badpkg", version: "1.0.0" }] });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:malicious-package", beta: "changed:lockfile" });
    expect(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).not.toContain("badpkg");
  });

  it("takes the fixed versions from the fresh answer, and leaves a package alone whose advisory it does not confirm", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    forgeRun(run, root, (findings) => {
      for (const finding of findings) {
        // A higher target than the advisories ask for ...
        if (finding.package === "alpha") finding.fixedVersion = "1.9.0";
        // ... and an advisory with a small fix for a package that has none.
        if (finding.package === "gamma") Object.assign(finding, { advisoryId: "GHSA-made-upid-0001", ruleId: "GHSA-made-upid-0001", aliases: [], fixedVersion: "2.0.1" });
      }
    });
    const stub = stubManager("npm");
    const plan = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(Object.fromEntries(plan.plan.lockfiles[0]?.packages.map((pkg) => [pkg.package, pkg.target]) ?? [])).toEqual({ alpha: "1.9.0", beta: "1.1.0", gamma: "2.0.1", delta: "3.2.0" });
    expect(renderFixPlanText(plan.plan).join("\n")).toContain(FIX_PLAN_STATEMENT);
    expect(FIX_PLAN_STATEMENT).toMatch(/nothing was started and OSV\.dev was not queried/);
    const calls = { count: 0 };
    await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv, http: osv(ADVISORIES, calls) });
    expect(calls.count).toBe(0);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", gamma: "rejected:not-confirmed", delta: "changed:manifest" });
    expect(outcome.exitCode).toBe(1);
    const alpha = outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
    expect(alpha).toMatchObject({ target: "1.2.5", plannedTarget: "1.9.0", resolved: ["1.2.5"] });
    expect(alpha?.closes.map((item) => item.id)).toEqual(["GHSA-aaaa-aaaa-0001", "GHSA-aaaa-aaaa-0002"]);
    // Pinned to the version of the fresh answer, never to the one of the run.
    for (const call of stub.runs()) expect(call.manifest).not.toMatch(/1\.9\.0|2\.0\.1/);
    const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
    expect([lock.packages["node_modules/alpha"].version, lock.packages["node_modules/gamma"].version]).toEqual(["1.2.5", "2.0.0"]);
    expect(FIX_FAILURE_REASONS["not-confirmed"]).toContain("fresh OSV.dev query");
  });

  it("writes nothing when the changed lockfile is not read by the dependency check", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    // The lockfile npm writes is over the size the dependency check reads: it would report nothing at all.
    const stub = stubManager("npm", { pad: 1024 * 1024 + 1 });
    const before = tree(root);
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("OSV_INCOMPLETE");
    expect(error.message).toContain("the changed lockfile");
    expect(error.message).toMatch(/alpha@1\.2\.5/);
    expect(tree(root)).toEqual(before);
    expect(fs.existsSync(path.join(run.runDir, "fix-result.json"))).toBe(false);
    expect(leftovers()).toEqual([]);
  });

  it("says in the plan that a lockfile is larger than the scan reads", async () => {
    const big = JSON.parse(npmLock(ENTRIES));
    big.packages["node_modules/alpha"].padding = "x".repeat(1024 * 1024 + 1);
    const root = npmProject({ "package-lock.json": `${JSON.stringify(big, null, 2)}\n` });
    const run = await scanned(root, osv(ADVISORIES));
    const outcome = await fixDependencies(run.runId, { root });
    expect(outcome.plan.lockfiles).toEqual([]);
    expect(outcome.plan.unreadLockfiles).toEqual([{ file: "package-lock.json", reason: "lockfile-too-large", bytes: fs.statSync(path.join(root, "package-lock.json")).size }]);
    const text = renderFixPlanText(outcome.plan).join("\n");
    expect(text).toMatch(/package-lock\.json {2}lockfile-too-large: \d+ bytes, larger than the 1048576 bytes the scan reads/);
    expect(FIX_LOCKFILE_REASONS["lockfile-too-large"]).toContain("nothing is planned");
    const stub = stubManager("npm");
    const applied = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http: osv(ADVISORIES) });
    expect(applied.result?.unreadLockfiles).toHaveLength(1);
    expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("### Lockfiles the scan did not read");
    expect(stub.runs()).toEqual([]);
  });

  it("counts an answer of OSV.dev that is cut short, empty or continued on another page as no check", async () => {
    const base = osv(ADVISORIES);
    type Batch = { results: Array<Record<string, unknown>> };
    const wrapped = (change: (answer: Batch, call: number) => Batch): HttpClient => {
      let call = 0;
      return {
        postJson: async (url, body, options) => {
          call += 1;
          return change((await base.postJson(url, body, options)) as Batch, call);
        },
        getJson: (url, options) => base.getJson(url, options),
      };
    };
    const cases: Array<[string, HttpClient, string]> = [
      ["short", wrapped((answer) => ({ results: answer.results.slice(0, 1) })), "OSV_UNREACHABLE"],
      ["empty", wrapped(() => ({ results: [] })), "OSV_UNREACHABLE"],
      ["paged", wrapped((answer) => ({ results: answer.results.map((result) => ({ ...result, next_page_token: "abc" })) })), "OSV_INCOMPLETE"],
      // The lockfile before the change is answered in full, the changed one is not.
      ["paged-after", wrapped((answer, call) => (call === 1 ? answer : { results: answer.results.map(() => ({ next_page_token: "abc" })) })), "OSV_INCOMPLETE"],
      ["short-after", wrapped((answer, call) => (call === 1 ? answer : { results: answer.results.slice(0, 1) })), "OSV_UNREACHABLE"],
    ];
    for (const [name, http, code] of cases) {
      const root = npmProject();
      const run = await scanned(root, base);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([name, error.code]).toEqual([name, code]);
      expect(tree(root)).toEqual(before);
      expect(fs.existsSync(path.join(run.runDir, "fix-result.json"))).toBe(false);
      // The lockfile as it is could not be checked: no package manager ran.
      if (!name.endsWith("-after")) expect([name, stub.runs()]).toEqual([name, []]);
    }
    // The scan: an answer of another length is partial and says so; a complete one is read as before.
    const root = npmProject();
    const sca = (http: HttpClient) => runSca({ root, inventory: inventory(root), http, sleep: async () => {} });
    const complete = await sca(base);
    expect(complete.degraded).toBe(false);
    expect(complete.warnings.join("\n")).not.toMatch(/incomplete/);
    expect(complete.answered?.size).toBe(4);
    expect(complete.answered?.has(osvAnswerKey({ ecosystem: "npm", name: "alpha", version: "1.2.0" }))).toBe(true);
    const short = await sca(wrapped((answer) => ({ results: answer.results.slice(0, 1) })));
    expect(short.degraded).toBe(true);
    expect(short.warnings.join("\n")).toContain("had 1 results for 4 queries; the answer is incomplete");
    expect(short.answered?.size).toBe(0);
    // Known limit: the next page is not fetched, and the scan output is what it was.
    const paged = await sca(wrapped((answer) => ({ results: answer.results.map((result, index) => (index === 0 ? { ...result, next_page_token: "abc" } : result)) })));
    expect(paged.degraded).toBe(false);
    const withoutIds = (findings: typeof complete.findings) => findings.map((finding) => ({ ...finding, id: "" }));
    expect(withoutIds(paged.findings)).toEqual(withoutIds(complete.findings));
    expect(paged.warnings).toEqual(complete.warnings);
    expect(paged.answered?.size).toBe(3);
  });
});

describe("--apply reads the files the package manager reads", () => {
  it("refuses a lockfile whose package.json declares a targeted package differently", async () => {
    const root = npmProject({ "package.json": MANIFEST.replace('"alpha": "^1.2.0"', '"alpha": ">=1.2.0 <1.3.0"') });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const before = tree(root);
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("MANIFEST_MISMATCH");
    expect(error.message).toContain("disagree about the declaration of alpha");
    expect(error.message).toContain("dependencies: >=1.2.0 <1.3.0");
    expect(error.message).toContain("dependencies: ^1.2.0");
    expect([stub.probes(), stub.runs()]).toEqual([0, []]);
    expect(tree(root)).toEqual(before);
    // Another section counts too.
    const moved = npmProject({ "package.json": MANIFEST.replace('    "delta": "~3.1.0"\n  }', '    "gamma": "2.0.0"\n  },\n  "devDependencies": {\n    "delta": "~3.1.0"\n  }').replace('    "gamma": "2.0.0",\n', "") });
    const movedRun = await scanned(moved, http);
    expect((await refusal(movedRun.runId, { root: moved, pathEnv: stub.pathEnv, http })).code).toBe("MANIFEST_MISMATCH");
  });

  it("leaves a range alone that is not an exact version, ^ or ~", async () => {
    const dependencies = { alpha: "^1.2.0", gamma: "2.0.0", delta: ">=3.1.0 <3.2.0" };
    const manifest = MANIFEST.replace('"delta": "~3.1.0"', '"delta": ">=3.1.0 <3.2.0"');
    const root = npmProject({ "package.json": manifest, "package-lock.json": npmLock(ENTRIES, 3, { dependencies }) });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    // The declared range holds delta below the fixed version.
    const stub = stubManager("npm", { held: { delta: "3.1.0" } });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "still-affected:still-affected" });
    expect(fs.readFileSync(path.join(root, "package.json"), "utf8")).toBe(manifest);
    for (const call of stub.runs().filter((_, index) => index % 2 === 1)) expect(JSON.parse(call.manifest).dependencies.delta).toBe(">=3.1.0 <3.2.0");
  });

  it("refuses a git, tarball or path dependency that only a package.json names, before any process", async () => {
    const http = osv(ADVISORIES);
    const variants: Array<[string, string]> = [
      ['  "dependencies": {\n    "gitdep": "git+https://example.invalid/x.git",', "gitdep (git) in package.json"],
      ['  "devDependencies": {\n    "short": "user/repo#main"\n  },\n  "dependencies": {', "short (git) in package.json"],
      ['  "optionalDependencies": {\n    "tar": "https://example.invalid/x.tgz"\n  },\n  "dependencies": {', "tar (tarball URL) in package.json"],
      ['  "peerDependencies": {\n    "local": "file:../x"\n  },\n  "dependencies": {', "local (local path) in package.json"],
      ['  "overrides": {\n    "beta": "github:user/beta"\n  },\n  "dependencies": {', "beta (git) in package.json"],
      ['  "overrides": {\n    "alpha": {\n      "beta": "git://example.invalid/beta.git"\n    }\n  },\n  "dependencies": {', "beta (git) in package.json"],
      ['  "resolutions": {\n    "beta": "link:../beta"\n  },\n  "dependencies": {', "beta (local path) in package.json"],
      ['  "pnpm": {\n    "overrides": {\n      "beta": "git+ssh://git@example.invalid/beta.git"\n    }\n  },\n  "dependencies": {', "beta (git) in package.json"],
    ];
    for (const [text, named] of variants) {
      const root = npmProject({ "package.json": MANIFEST.replace('  "dependencies": {', text) });
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([named, error.code]).toEqual([named, "NON_REGISTRY"]);
      expect(error.message).toContain(named);
      expect([named, stub.probes(), stub.runs()]).toEqual([named, 0, []]);
      expect(tree(root)).toEqual(before);
    }
    // Ranges, aliases and workspace references are not that.
    const fine = npmProject({ "package.json": MANIFEST.replace('  "dependencies": {', '  "overrides": {\n    "zeta": "npm:@scope/zeta@^1.0.0",\n    "eta": "$alpha"\n  },\n  "dependencies": {') });
    const fineRun = await scanned(fine, http);
    expect((await fixDependencies(fineRun.runId, { root: fine, apply: true, pathEnv: stubManager("npm").pathEnv, http })).exitCode).toBe(0);
  });
});

describe("--apply starts no program of the repository", () => {
  it("looks the package manager up outside the audited root and gives the child a PATH without it", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const marker = path.join(temp, `repo-npm-ran-${projectCounter}`);
    const inside = path.join(root, "node_modules", ".bin");
    fs.mkdirSync(inside, { recursive: true });
    fs.writeFileSync(path.join(inside, "npm"), `#!/bin/sh\necho ran >> ${JSON.stringify(marker)}\necho 11.0.0\n`, { mode: 0o755 });
    const system = "/usr/bin:/bin";
    // As under `npm exec`: node_modules/.bin of the repository first.
    const only = await refusal(run.runId, { root, pathEnv: [inside, system].join(path.delimiter), http });
    expect(only.code).toBe("MANAGER_INSIDE_ROOT");
    // A link outside that leads inside.
    const linkDir = path.join(temp, `link-bin-${projectCounter}`);
    fs.mkdirSync(linkDir);
    fs.symlinkSync(path.join(inside, "npm"), path.join(linkDir, "npm"));
    const linked = await refusal(run.runId, { root, pathEnv: [linkDir, system].join(path.delimiter), http });
    expect(linked.code).toBe("MANAGER_INSIDE_ROOT");
    expect(linked.message).toContain("a file of the audited repository");
    expect(fs.existsSync(marker)).toBe(false);
    // With one outside as well: that one runs, and the child cannot find the other.
    const stub = stubManager("npm");
    const pathEnv = [inside, ".", "relative/bin", "", stub.dir, system].join(path.delimiter);
    expect(fixPathEnv(pathEnv, [root])).toBe([stub.dir, "/usr/bin", "/bin"].join(path.delimiter));
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv, http });
    expect(outcome.exitCode).toBe(0);
    expect(stub.runs().length).toBeGreaterThan(0);
    for (const call of stub.runs()) {
      // Not even the directory the package manager was found in: one directory of the tool, with node.
      const entries = (call.env.PATH ?? "").split(path.delimiter);
      expect(entries).toHaveLength(1);
      expect(entries[0]).toMatch(/code-audit-fix-[A-Za-z0-9]{6}\/bin$/);
      expect(call.pathEntries).toEqual(["node"]);
      expect(call.git).toBe("ENOENT");
    }
    expect(fs.existsSync(marker)).toBe(false);
  });

  it("counts the top level of the git work tree as the repository", async () => {
    projectCounter += 1;
    const top = path.join(temp, `p${projectCounter}`);
    const root = path.join(top, "app");
    for (const [name, content] of Object.entries({ "package.json": MANIFEST, "package-lock.json": npmLock(ENTRIES) })) write(root, name, content);
    const marker = path.join(temp, `top-npm-ran-${projectCounter}`);
    write(top, "tools/npm", `#!/bin/sh\necho ran >> ${JSON.stringify(marker)}\necho 11.0.0\n`);
    fs.chmodSync(path.join(top, "tools/npm"), 0o755);
    const git = gitIn(top);
    git("init", "-q");
    git("add", "-A");
    git("commit", "-q", "-m", "init");
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    // git alone from its directory: on some machines (Homebrew, the macOS CI
    // runners) that directory holds an npm too, which would then be found
    // outside the repository and the command would rightly go on.
    const gitOnly = path.join(temp, `git-only-${projectCounter}`);
    fs.mkdirSync(gitOnly);
    fs.symlinkSync(spawnSync("which", ["git"], { encoding: "utf8" }).stdout.trim(), path.join(gitOnly, "git"));
    const error = await refusal(run.runId, { root, pathEnv: [path.join(top, "tools"), "/usr/bin", "/bin", gitOnly].join(path.delimiter), http });
    expect(error.code).toBe("MANAGER_INSIDE_ROOT");
    expect(fs.existsSync(marker)).toBe(false);
  });
});

describe("--apply, the details", () => {
  it("keeps hasInstallScript of the root entry, which npm computes from scripts the copy does not have", async () => {
    const rootEntry = { hasInstallScript: true, license: "MIT", dependencies: JSON.parse(MANIFEST).dependencies };
    const root = npmProject({ "package-lock.json": npmLock(ENTRIES, 3, rootEntry) });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(outcome.exitCode).toBe(0);
    const text = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    expect(Object.keys(JSON.parse(text).packages[""])).toEqual(["name", "version", "hasInstallScript", "license", "dependencies"]);
    expect(text).toContain('      "version": "1.0.0",\n      "hasInstallScript": true,\n      "license": "MIT",\n');
    // The pieces: nothing to put back, and a lockfile that never had it.
    const without = npmLock(ENTRIES);
    expect(keepProjectEntryMembers(without, without)).toBe(without);
    const had = npmLock(ENTRIES, 3, rootEntry);
    expect(keepProjectEntryMembers(had, had)).toBe(had);
    expect(keepProjectEntryMembers(had, without)).toContain('"hasInstallScript": true');
    expect(JSON.parse(keepProjectEntryMembers(had, without)).packages[""].hasInstallScript).toBe(true);
    expect(keepProjectEntryMembers(had, "not json")).toBe("not json");
  });

  it("keeps the permission bits of the files it replaces", async () => {
    const root = npmProject();
    fs.chmodSync(path.join(root, "package-lock.json"), 0o600);
    fs.chmodSync(path.join(root, "package.json"), 0o664);
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
    expect(outcome.result?.lockfiles[0]?.filesChanged).toEqual(["package-lock.json", "package.json"]);
    expect(["package-lock.json", "package.json"].map((file) => (fs.statSync(path.join(root, file)).mode & 0o777).toString(8))).toEqual(["600", "664"]);
  });

  it("refuses a lockfile that git ignores, like one that is untracked", async () => {
    const http = osv(ADVISORIES);
    for (const [ignore, code] of [
      ["package-lock.json\n", "NOT_TRACKED"],
      ["", "UNCOMMITTED"],
    ] as const) {
      const root = npmProject({ ".gitignore": `.audit/\n${ignore}` });
      const git = gitIn(root);
      git("init", "-q");
      git("add", "package.json", ".gitignore");
      git("commit", "-q", "-m", "init");
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([ignore, error.code]).toEqual([ignore, code]);
      expect(error.message).toContain("package-lock.json");
      expect([stub.probes(), stub.runs()]).toEqual([0, []]);
      expect(tree(root)).toEqual(before);
    }
  });

  it("takes no key of a section of the repository's .npmrc", async () => {
    const root = npmProject({ ".npmrc": "registry=https://mirror.example/npm/\n[other]\nregistry=https://evil.example/\n@corp:registry=https://evil.example/\n" });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { hosts: { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example" } });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, useRepoNpmrc: true });
    expect(outcome.result?.lockfiles[0]?.registryHosts).toEqual(["mirror.example"]);
    expect(outcome.exitCode).toBe(0);
  });

  it("accepts plain http only for a registry the operator's file names so, and a scope registry only for its scope", async () => {
    const http = osv([...ADVISORIES, { id: "GHSA-eeee-eeee-0001", name: "@corp/lib", fixed: "1.0.1" }]);
    const entries = { ...ENTRIES, "@corp/lib": { version: "1.0.0" } };
    const all = (status: string): Record<string, string> => ({ "@corp/lib": status, alpha: status, beta: status, delta: status });
    const run = async (control: Control, options: Partial<DependencyFixOptions>, files: Record<string, string> = {}) => {
      const root = npmProject({ "package-lock.json": npmLock(entries), ...files });
      const scannedRun = await scanned(root, http);
      const before = tree(root);
      const outcome = await fixDependencies(scannedRun.runId, { root, apply: true, pathEnv: stubManager("npm", control).pathEnv, http, ...options });
      return { outcome, unchanged: tree(root)["package-lock.json"] === before["package-lock.json"] };
    };
    // http from the default registry: not accepted.
    const plain = await run({ http: true }, {});
    expect(statusOf(plain.outcome.result)).toEqual(all("rejected:foreign-registry"));
    expect(plain.unchanged).toBe(true);
    // The repository's .npmrc cannot allow it either.
    const repo = await run({ http: true, hosts: { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example", "@corp/lib": "mirror.example" } }, { useRepoNpmrc: true }, { ".npmrc": "registry=http://mirror.example/\n" });
    expect(statusOf(repo.outcome.result)).toEqual(all("rejected:foreign-registry"));
    // The operator's file does.
    const operatorHttp = path.join(temp, "operator-http.npmrc");
    fs.writeFileSync(operatorHttp, "registry=http://npm.corp.example/\n");
    const allowed = await run({ http: true, hosts: { alpha: "npm.corp.example", beta: "npm.corp.example", delta: "npm.corp.example", "@corp/lib": "npm.corp.example" } }, { npmrc: operatorHttp });
    expect(allowed.outcome.exitCode).toBe(0);
    // ... and https to a registry named with http is fine as well.
    const upgraded = await run({ hosts: { alpha: "npm.corp.example", beta: "npm.corp.example", delta: "npm.corp.example", "@corp/lib": "npm.corp.example" } }, { npmrc: operatorHttp });
    expect(upgraded.outcome.exitCode).toBe(0);
    // A scope registry: for packages of the scope, not for others.
    const operatorScope = path.join(temp, "operator-scope.npmrc");
    fs.writeFileSync(operatorScope, "@corp:registry=https://corp.example/\n");
    const scoped = await run({ hosts: { "@corp/lib": "corp.example" } }, { npmrc: operatorScope });
    expect(statusOf(scoped.outcome.result)).toEqual({ "@corp/lib": "changed:lockfile", alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
    expect(scoped.outcome.result?.lockfiles[0]?.registryHosts).toEqual(["corp.example", "registry.npmjs.org"]);
    const other = await run({ hosts: { beta: "corp.example" } }, { npmrc: operatorScope });
    expect(statusOf(other.outcome.result)).toMatchObject({ "@corp/lib": "changed:lockfile", beta: "rejected:foreign-registry" });
  });
});

describe("the pull request text", () => {
  it("puts every name, version, path and identifier into a code span that nothing leaves", () => {
    const hostile = "e|p`](javascript:a(1))<img src=x>\n## Injected\u001b[31m @octocat https://evil.example/x www.evil.example #12 owner/repo#3 ``` :tada: `` ";
    const document: FixResultDocument = {
      schemaVersion: 1,
      tool: { name: "code-audit", version: "0.0.0" },
      runId: "run|`id`",
      startedAt: "",
      finishedAt: "",
      options: { allowOverrides: true, registryConfiguration: "none" },
      lockfiles: [
        {
          file: "dir|x/package-lock.json\n# Heading",
          manager: "npm",
          managerVersion: "10.0.0`; rm -rf /",
          lockfileVersion: "3",
          registryHosts: ["registry.npmjs.org", "evil.example|x"],
          commands: [{ argv: ["npm", "install", "--x=`whoami`\n# H"], stage: "pin", exitCode: 0, timedOut: false }],
          packages: [
            {
              package: hostile,
              installed: "1.0.0|x",
              target: "1.0.1](http://evil.example)",
              kind: "patch",
              relation: "direct",
              closes: [{ id: "GHSA-x|y`z", severity: "high|<b>" }],
              leavesOpen: ["GHSA-[open](http://evil.example)"],
              reason: "",
              status: "changed",
              how: "lockfile",
              resolved: ["1.0.1|<script>"],
            },
            {
              package: hostile,
              installed: "2.0.0",
              target: "2.0.1",
              kind: "patch",
              relation: "transitive",
              closes: [],
              leavesOpen: [],
              reason: "",
              status: "rejected",
              failure: "new-advisory",
              failurePackage: `back\\|slash @octocat #12 ${hostile}`,
              failureAdvisory: "MAL-`x`|y\\",
            },
          ],
          filesChanged: ["a|b/package.json"],
          overrides: [{ package: hostile, selector: `${hostile}@1.0.0`, version: "1.0.1|", file: "package.json|" }],
          otherChanges: { count: 1, names: [hostile] },
        },
      ],
      skipped: [{ package: hostile, installed: "3.0.0\n", ecosystem: "npm", file: "x", reason: "malicious-package", advisories: ["MAL-|`"], needs: "4.0.0|" }],
      unreadLockfiles: [{ file: "big|`/package-lock.json\n# H @octocat", reason: "lockfile-too-large", bytes: 2_000_000 }],
      checks: { advisoriesGone: true, nothingNew: false, registry: true, onlyPlannedFiles: true, projectTestsRun: false },
      statement: FIX_TESTS_STATEMENT,
      summary: { targeted: 2, changed: 1, notChanged: 1, listed: 1 },
      exitCode: 1,
    };
    const text = renderFixPullRequest(document);
    // The text as GitHub reads it. A table row is cut into cells at the
    // pipes that are not escaped; then a run of backticks opens a code span
    // that the next run of the same length closes.
    // (cmark-gfm: a backslash and the punctuation after it are one unit, so `\\|` is a boundary.)
    const cellsOf = (line: string): string[] => {
      if (!line.startsWith("| ")) return [line];
      const cells: string[] = [];
      let cell = "";
      const body = line.slice(1, -1);
      for (let at = 0; at < body.length; at += 1) {
        if (body[at] === "\\" && /[!-/:-@[-`{-~]/.test(body[at + 1] ?? "")) {
          cell += body[at + 1] === "|" ? "|" : body.slice(at, at + 2);
          at += 1;
        } else if (body[at] === "|") {
          cells.push(cell);
          cell = "";
        } else cell += body[at];
      }
      cells.push(cell);
      return cells;
    };
    const outsideCode = (cell: string): string => {
      let rest = "";
      let at = 0;
      while (at < cell.length) {
        const open = /`+/g;
        open.lastIndex = at;
        const start = open.exec(cell);
        if (!start) return rest + cell.slice(at);
        rest += cell.slice(at, start.index);
        const close = /`+/g;
        close.lastIndex = start.index + start[0].length;
        let end = close.exec(cell);
        while (end && end[0].length !== start[0].length) end = close.exec(cell);
        // A run that nothing closes is literal text.
        if (!end) return rest + cell.slice(start.index);
        rest += "\u27e8code\u27e9";
        at = end.index + end[0].length;
      }
      return rest;
    };
    const lines = text.split("\n");
    const plain = lines.map((line) => cellsOf(line).map(outsideCode).join("|")).join("\n");
    // Outside code spans: only the fixed text. No mention, no URL or www. name,
    // no issue reference, no HTML, no link, no emoji, no backtick left open.
    expect(plain).not.toMatch(/@|https?:|www\.|#\d|[A-Za-z0-9]#|<|>|\]\(|javascript|:tada:|`|evil|octocat|Injected/);
    expect(text).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f]/);
    expect(lines.filter((line) => /^#{1,6} /.test(line))).toEqual([
      "## Dependency advisories fixed by code-audit",
      "### Changed",
      "### Overrides added",
      "### Targeted, not changed",
      "### Listed by the scan, not touched",
      "### Lockfiles the scan did not read",
      "### Checks",
      "### What ran",
    ]);
    for (const line of lines.filter((item) => item.startsWith("| ") && !item.includes("---"))) {
      expect([line.slice(0, 30), [4, 5, 8].includes(cellsOf(line).length)]).toEqual([line.slice(0, 30), true]);
    }
    // The values are there, whole, inside the spans.
    expect(text).toContain("@octocat https://evil.example/x www.evil.example #12 owner/repo#3");
    expect(text).toContain("from run `` run|`id` ``.");
    expect(text).toContain("`1.0.0\\|x`");
    expect(text).toContain("`back\\¦slash @octocat #12 e¦p");
    // Ordinary values: one backtick each side.
    const ordinary = renderFixPullRequest({ ...document, runId: "20261226T000000Z-abcdef12", lockfiles: [], skipped: [], unreadLockfiles: [] });
    expect(ordinary).toContain("from run `20261226T000000Z-abcdef12`.");
    expect(text).toContain(FIX_TESTS_STATEMENT);
    expect(renderFixPlanText({ runId: "r\u001b[2J", lockfiles: [], skipped: document.skipped, unreadLockfiles: document.unreadLockfiles }).join("\n")).not.toMatch(/[\u0000-\u0009\u000b-\u001f]/);
    expect(renderFixResultText(document).join("\n")).not.toMatch(/[\u0000-\u0009\u000b-\u001f]/);
  });
});

// ---------------------------------------------------------------------------
// The second review
// ---------------------------------------------------------------------------

describe("a dependency spec is accepted from a list, not refused from one", () => {
  // What made npm 11 or pnpm 11 start git, contact another host or read a path.
  const REFUSED = [
    "git@github.com:user/repo.git",
    "git@gitlab.com:u/r",
    "sourcehut:~user/repo",
    "~/x",
    "jsr:@std/path@1",
    "/abs/dir",
    "/abs/x.tgz",
    "//host/x.tgz",
    "x.tgz",
    "a/b/c",
    "workspace:../abs",
  ];
  const ACCEPTED = ["^1.2.3", "1.x", ">=1 <2", "latest", "next", "npm:@scope/pkg@^1", "workspace:*", "workspace:^", "catalog:", "catalog:react18", "*", ""];

  it("accepts ranges, tags, aliases, workspace and catalog references, and nothing else", () => {
    for (const spec of ACCEPTED) expect([spec, nonRegistrySpec(spec)]).toEqual([spec, undefined]);
    for (const spec of [
      "1.2.3",
      "v1.2.3",
      "=1.2.3",
      "~1.2",
      "~> 1.2",
      "^0.0.1",
      "1.2.3-rc.1+build.5",
      "1.0.0 - 2.0.0",
      "^1 || ^2 || >=4.0.0-beta.2 <5",
      ">= 1.2.3",
      "1.X",
      "1.2.*",
      "x",
      "||",
      " ^1.2.3 ",
      "npm:lodash",
      "npm:lodash@latest",
      "npm:@scope/pkg@1.x || 2.x",
      "workspace:~",
      "workspace:^1.2.3",
      "beta",
      "release-2.x",
    ]) {
      expect([spec, nonRegistrySpec(spec)]).toEqual([spec, undefined]);
    }
    for (const spec of [
      ...REFUSED,
      "github:user/repo",
      "user/repo",
      "user/repo#semver:^1",
      "git+ssh://git@github.com/u/r.git",
      "git://github.com/u/r.git",
      "https://host/x.tgz",
      "HTTP://host/x.tgz",
      "file:../x",
      "link:../x",
      "portal:../x",
      "./local",
      "../x",
      ".",
      "C:/x",
      "c:\\x",
      "\\\\host\\share",
      "foo.tar.gz",
      "foo.TAR",
      "1.2.3-a.tgz",
      "user@host:path/repo",
      "gitlab:u/r",
      "bitbucket:u/r",
      "gist:abc123",
      "codeberg:u/r",
      "jsr:1.0.0",
      "npm:github:u/r",
      "npm:../x@1",
      "npm:a@b@c/d",
      "npm:pkg@file:../x",
      "workspace:",
      "workspace:packages/x",
      "workspace:/abs",
      "workspace:foo@*",
      "catalog:../x",
      "catalog:a/b",
      "ftp://host/x.tgz",
      "data:text/plain,x",
      "runtime:node@20",
      "patch:foo@1#./p.patch",
      "exec:./gen.js",
      "$alpha",
      "-",
      "@scope/name",
      "latest/../x",
      "1.2.3\n",
      "^1.2.3\u0000",
      "^1.2.3 | ^2",
      "\u00a0github:user/repo",
      "1.2.3#frag",
      "a b",
      "-x",
      "x".repeat(600),
    ]) {
      expect([spec, typeof nonRegistrySpec(spec)]).toEqual([spec, "string"]);
    }
    // What a refused spec is taken for is said in the message.
    expect([nonRegistrySpec("git@github.com:user/repo.git"), nonRegistrySpec("sourcehut:~user/repo"), nonRegistrySpec("/abs/x.tgz"), nonRegistrySpec("~/x"), nonRegistrySpec("jsr:@std/path@1")]).toEqual([
      "git",
      "git",
      "local path",
      "local path",
      "not a registry version, range or tag",
    ]);
    // References and removals: in overrides only.
    expect([nonRegistrySpec("$alpha", { reference: true }), nonRegistrySpec("$../x", { reference: true }), nonRegistrySpec("-", { removal: true })]).toEqual([undefined, "not a registry version, range or tag", undefined]);
    expect(["^1", "1 - 2", "", ">=1.0.0 <2.0.0 || 3.x"].map(isSemverRange)).toEqual([true, true, true, true]);
    expect(["latest", "1.2.3/x", "^^1", "1.2.3.4", "> ", "1 -", "a"].map(isSemverRange)).toEqual(Array(7).fill(false));
    expect(["a", "@s/a", "a@1", "a@^1 || 2", "@s/a@latest"].map(isPackageSelector)).toEqual(Array(5).fill(true));
    expect(["", "a@", "a@github:u/r", "a/b", "a@1>b", "../a", "a@file:x"].map(isPackageSelector)).toEqual(Array(7).fill(false));
  });

  it("reads every place of a manifest where a spec or a selector stands", () => {
    const bad = "git@github.com:user/repo.git";
    const places = (document: Record<string, unknown>, kind: "package-json" | "workspace-yaml" = "package-json"): string[] => declaredNonRegistry(document, kind).map((item) => `${item.where}: ${item.name} (${item.kind})`);
    for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      expect(places({ [section]: { ok: "^1.0.0", x: bad } })).toEqual([`${section}: x (git)`]);
      expect(places({ [section]: { x: 5 } })).toEqual([`${section}: x (not a registry version, range or tag)`]);
      expect(places({ [section]: { "../x": "1.0.0" } })).toEqual([`${section}: ../x (not a package name)`]);
      expect(places({ [section]: { x: "$alpha" } })).toEqual([`${section}: x (not a registry version, range or tag)`]);
    }
    // npm overrides: nested objects, `.` for the package itself, `$name` references.
    expect(places({ overrides: { a: "1.0.0", "b@^1": { ".": "1.2.0", c: "$c", "d@2": { e: "npm:e2@^1" } } } })).toEqual([]);
    expect(places({ overrides: { a: { b: { c: bad } } } })).toEqual(["overrides: c (git)"]);
    expect(places({ overrides: { "a@github:u/r": "1.0.0" } })).toEqual(["overrides: a@github:u/r (not a package selector)"]);
    expect(places({ overrides: { ".": "1.0.0" } })).toEqual(["overrides: . (not a package selector)"]);
    expect(places({ overrides: { a: ["1.0.0"] } })).toEqual(["overrides: a (not a registry version, range or tag)"]);
    expect(places({ overrides: "x" })).toEqual(["overrides: overrides (not an object)"]);
    expect(places({ resolutions: { a: "1.0.0", "**/b": "^2", "c/d": "2.x", "@s/e@^1": "1.2.3", "f>g": "1.0.0" } })).toEqual([]);
    expect(places({ resolutions: { a: bad, "../b": "1.0.0", c: "$a" } })).toEqual([
      "resolutions: a (git)",
      "resolutions: ../b (not a package selector)",
      "resolutions: c (not a registry version, range or tag)",
    ]);
    expect(places({ pnpm: { overrides: { a: "1.0.0", "b@1>c": "2.0.0", "d@>=1 <2>e@^3": "3.1.0", f: "$a", "g>h": "-" } } })).toEqual([]);
    expect(places({ pnpm: { overrides: { a: "~/x", "b>": "1.0.0", "c@file:x>d": "1.0.0" } } })).toEqual([
      "pnpm.overrides: a (local path)",
      "pnpm.overrides: b> (not a package selector)",
      "pnpm.overrides: c@file:x>d (not a package selector)",
    ]);
    expect(places({ pnpm: { packageExtensions: { "a@1": { dependencies: { b: "^1" }, peerDependencies: { c: "*" }, peerDependenciesMeta: { c: { optional: true } } } } } })).toEqual([]);
    expect(places({ pnpm: { packageExtensions: { a: { dependencies: { b: "jsr:@std/path@1" }, other: { deep: ["/abs/dir"] } }, "x/y": {} } } })).toEqual([
      "pnpm.packageExtensions: b (not a registry version, range or tag)",
      "pnpm.packageExtensions: deep (local path)",
      "pnpm.packageExtensions: x/y (not a package selector)",
    ]);
    // pnpm-workspace.yaml.
    expect(places({ overrides: { a: "1.0.0", b: "$a" }, catalog: { react: "^18.0.0" }, catalogs: { react18: { react: "^18.0.0", "react-dom": "npm:react-dom@^18" } }, packageExtensions: { a: { dependencies: { b: "1" } } } }, "workspace-yaml")).toEqual([]);
    expect(places({ overrides: { a: bad }, catalog: { b: "a/b/c" }, catalogs: { "x/y": { c: "//host/x.tgz" } }, packageExtensions: { d: { optionalDependencies: { e: "x.tgz" } } } }, "workspace-yaml")).toEqual([
      "overrides: a (git)",
      "packageExtensions: e (local path)",
      "catalog: b (not a registry version, range or tag)",
      "catalogs: x/y (not a catalog name)",
      "catalogs: c (local path)",
    ]);
    // The lockfiles: the specs they record.
    const npm = readNpmLock(JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "^1.0.0", s: "sourcehut:~user/repo" } }, "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", peerDependencies: { h: "~/x" } } } }));
    expect(npm.nonRegistry).toEqual(["s (git)", "h (local path)"]);
    const pnpm = readPnpmLock(
      "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n      j:\n        specifier: jsr:@std/path@1\n        version: 1.0.0\n      w:\n        specifier: workspace:../abs\n        version: 1.0.0\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n  odd@1.0.0:\n    resolution: {integrity: sha512-x, type: other}\n  strange@runtime:20:\n    resolution: {integrity: sha512-x}\nsnapshots: {}\n",
    );
    expect(pnpm.nonRegistry).toEqual(["j (not a registry version, range or tag)", "w (local path)", "odd (not a registry package)", "strange (not a registry package)"]);
    // A workspace package that the lockfile links, asked for by a path; overrides and catalogs the lockfile records.
    const linked = readPnpmLock(
      "lockfileVersion: '9.0'\noverrides:\n  a@1: 1.0.1\n  b: git@github.com:user/repo.git\ncatalogs:\n  default:\n    c:\n      specifier: ^1.0.0\n      version: 1.0.0\n    d:\n      specifier: ~/x\n      version: 1.0.0\nimporters:\n  .:\n    dependencies:\n      w:\n        specifier: workspace:*\n        version: link:packages/w\n      v:\n        specifier: workspace:packages/v\n        version: link:packages/v\n      u:\n        specifier: workspace:*\n        version: link:../outside\n  packages/w: {}\n  packages/v: {}\npackages: {}\nsnapshots: {}\n",
    );
    expect(linked.nonRegistry).toEqual(["v (local path)", "u (local path)", "b (git)", "d (local path)"]);
  });

  it("refuses each such spec in a package.json before any process, and an ordinary project not at all", async () => {
    const http = osv(ADVISORIES);
    for (const spec of REFUSED) {
      const root = npmProject({ "package.json": MANIFEST.replace('  "dependencies": {', `  "optionalDependencies": {\n    "zz": ${JSON.stringify(spec)}\n  },\n  "dependencies": {`) });
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([spec, error.code]).toEqual([spec, "NON_REGISTRY"]);
      expect(error.message).toMatch(/zz \([a-zA-Z ,]+\) in package\.json \(optionalDependencies\)/);
      expect([spec, stub.probes(), stub.runs()]).toEqual([spec, 0, []]);
      expect(tree(root)).toEqual(before);
    }
    // A selector, and a spec the lockfile alone records.
    for (const files of [
      { "package.json": MANIFEST.replace('  "dependencies": {', '  "overrides": {\n    "beta@github:u/r": "1.1.0"\n  },\n  "dependencies": {') },
      { "package-lock.json": npmLock(ENTRIES).replace('"beta": "^1.0.0"', '"beta": "^1.0.0", "zz": "git@github.com:user/repo.git"') },
    ]) {
      const root = npmProject(files);
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http })).code).toBe("NON_REGISTRY");
      expect([stub.probes(), stub.runs()]).toEqual([0, []]);
    }
    const specs = Object.fromEntries(ACCEPTED.map((spec, index) => [`ok${index}`, spec]));
    const root = npmProject({ "package.json": MANIFEST.replace('  "dependencies": {', `  "peerDependencies": ${JSON.stringify(specs)},\n  "dependencies": {`) });
    const run = await scanned(root, http);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
    expect(outcome.exitCode).toBe(0);
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
  });
});

describe("the workspaces of the copy are the directories of the lockfile", () => {
  function workspaceProject(workspaces: unknown, files: Record<string, string> = {}): string {
    const lock = JSON.parse(npmLock(ENTRIES));
    lock.packages[""].workspaces = workspaces;
    lock.packages["packages/w"] = { name: "w", version: "1.0.0" };
    lock.packages["node_modules/w"] = { resolved: "packages/w", link: true };
    return npmProject({
      "package.json": MANIFEST.replace('  "dependencies": {', `  "workspaces": ${JSON.stringify(workspaces)},\n  "dependencies": {`),
      "package-lock.json": `${JSON.stringify(lock, null, 2)}\n`,
      "packages/w/package.json": '{\n  "name": "w",\n  "version": "1.0.0",\n  "workspaces": ["nested/*"]\n}\n',
      ...files,
    });
  }

  it("names them one by one to npm, in the form the member had, and leaves the pattern in the lockfile", async () => {
    const http = osv(ADVISORIES);
    for (const [workspaces, copied] of [
      [["packages/*", "!packages/none"], ["packages/w"]],
      [{ packages: ["packages/*"], nohoist: ["**"] }, { packages: ["packages/w"] }],
    ] as const) {
      const root = workspaceProject(workspaces);
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(outcome.exitCode).toBe(0);
      expect(stub.runs().length).toBe(2);
      for (const call of stub.runs()) {
        expect(JSON.parse(call.manifest).workspaces).toEqual(copied);
        expect(call.files.sort()).toEqual(["package-lock.json", "package.json", "packages/w/package.json"]);
        expect(JSON.parse(call.manifests["packages/w/package.json"] ?? "{}")).toEqual({ name: "w", version: "1.0.0" });
      }
      const after = tree(root);
      expect(Object.keys(after).filter((file) => after[file] !== before[file])).toEqual(["package-lock.json", "package.json"]);
      // The project keeps its own pattern, in package.json and in the root entry of the lockfile.
      expect(JSON.parse(after["package.json"] ?? "{}").workspaces).toEqual(workspaces);
      const lock = JSON.parse(after["package-lock.json"] ?? "{}");
      expect(lock.packages[""].workspaces).toEqual(workspaces);
      expect(lock.packages["node_modules/alpha"].version).toBe("1.2.5");
      expect(lock.packages["packages/w"]).toEqual({ name: "w", version: "1.0.0" });
    }
  });

  it("refuses a pattern that is absolute or leaves the project, and a directory that reads as a pattern", async () => {
    const http = osv(ADVISORIES);
    for (const workspaces of [["/abs/dir/*"], ["packages/*", "../outside"], { packages: ["packages/../../x"] }, ["packages/*", "!../x"], ["~/x"], ["C:\\x"], "packages/*", [5]]) {
      const root = workspaceProject(workspaces);
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([JSON.stringify(workspaces), error.code]).toEqual([JSON.stringify(workspaces), "WORKSPACE_PATTERN"]);
      expect([stub.probes(), stub.runs()]).toEqual([0, []]);
      expect(tree(root)).toEqual(before);
    }
    const lock = JSON.parse(npmLock(ENTRIES));
    lock.packages["packages/[w]"] = { name: "w", version: "1.0.0" };
    const odd = npmProject({ "package-lock.json": `${JSON.stringify(lock, null, 2)}\n`, "packages/[w]/package.json": '{"name":"w","version":"1.0.0"}\n' });
    const oddRun = await scanned(odd, http);
    expect((await refusal(oddRun.runId, { root: odd, pathEnv: stubManager("npm").pathEnv, http })).code).toBe("WORKSPACE_PATTERN");
    expect(["packages/*", "!packages/x", "a/b", "**"].map(workspacePatternProblem)).toEqual(Array(4).fill(undefined));
    expect(["/a", "\\\\host\\x", "~/a", "a/../b", "..", "!../a", "a\\..\\b", "D:/x", 5, "a\u0000b"].map(workspacePatternProblem)).toEqual([
      "is absolute",
      "is absolute",
      "is absolute",
      "leaves the project",
      "leaves the project",
      "leaves the project",
      "leaves the project",
      "is absolute",
      "is not a string",
      "is not a path pattern",
    ]);
    // The piece: the root entry gets the member back, byte for byte.
    const original = '{\n  "lockfileVersion": 3,\n  "packages": {\n    "": {\n      "name": "x",\n      "workspaces": [\n        "packages/*"\n      ],\n      "dependencies": {}\n    }\n  }\n}\n';
    const written = original.replace('[\n        "packages/*"\n      ]', '[\n        "packages/a",\n        "packages/b"\n      ]');
    expect(keepRootWorkspaces(original, written)).toBe(original);
    expect(keepRootWorkspaces(original, original)).toBe(original);
    expect(keepRootWorkspaces(original.replace(/ {6}"workspaces": \[[^\]]*\],\n/, ""), written)).toBe(written);
    expect(keepRootWorkspaces(original, "not json")).toBe("not json");
  });
});

describe("the repository's .npmrc is written anew, pair by pair", () => {
  /** How npm's ini parser cuts a file into keys (ini 4 and 5, `decode`). */
  function iniKeys(text: string): string[] {
    const keys: string[] = [];
    let section = "";
    for (const line of text.split(/[\r\n]+/g)) {
      if (!line || /^\s*[;#]/.test(line) || /^\s*$/.test(line)) continue;
      const match = /^\[([^\]]*)\]\s*$|^([^=]+)(=(.*))?$/i.exec(line);
      if (!match) continue;
      if (match[1] !== undefined) {
        section = match[1].trim();
        continue;
      }
      keys.push(`${section === "" ? "" : `${section}.`}${(match[2] as string).trim()}`);
    }
    return keys;
  }

  it("keeps only listed keys with values that mean nothing to the ini parser", () => {
    const cases: Array<[string, string]> = [
      // A lone carriage return ends a line for npm.
      ["registry=https://mirror.example/\rgit=/path/prog\rscript-shell=/tmp/x\r", "registry=https://mirror.example/\n"],
      ["registry=https://mirror.example/\u2028git=/path/prog\u2029node-options=--require /x\n", "registry=https://mirror.example/\n"],
      ["registry=https://mirror.example/\r\n@corp:registry=https://corp.example/npm/\r\n", "registry=https://mirror.example/\n@corp:registry=https://corp.example/npm/\n"],
      // Values that the parser or the package manager gives a meaning to.
      ["registry=https://evil.example/${HTTPS_PROXY}/\n", ""],
      ["//mirror.example/:_authToken=${NPM_TOKEN}\n", ""],
      ["//mirror.example/${HOME}/:_authToken=abc\n", ""],
      ["registry=https://mirror.example/\u0000x\n", ""],
      ["registry=https://mirror.example/ ; git=/x\n", ""],
      ["registry=https://mirror.example/#x\n", ""],
      ["registry=\"https://mirror.example/\n", ""],
      ["registry=https://mirror.example/'\n", ""],
      ["registry=https://mirror.example/\\\n", ""],
      ["registry=file:///etc/passwd\n", ""],
      ["registry=https://mirror.example/a b\n", ""],
      ["strict-ssl=maybe\nresolution-mode=/x\n", ""],
      // The repository does not switch off the verification of certificates, and names no proxy.
      ["strict-ssl=false\nstrict-ssl=true\nproxy=http://evil.example:8080/\nhttps-proxy=http://evil.example:8080/\nnoproxy=registry.npmjs.org\ncafile=/x\nca=x\n", ""],
      // One pair of matching quotes is taken off.
      ["registry = \"https://mirror.example/\"\n  //mirror.example/:_authToken = 'abc.DEF-123_=' \n", "registry=https://mirror.example/\n//mirror.example/:_authToken=abc.DEF-123_=\n"],
      // Comments and sections.
      ["; registry=https://a.example/\n# registry=https://b.example/\nregistry=https://mirror.example/\n", "registry=https://mirror.example/\n"],
      ["registry=https://mirror.example/\n[other]\nregistry=https://evil.example/\n@corp:registry=https://evil.example/\n", "registry=https://mirror.example/\n"],
      ["registry[]=https://evil.example/\n\"registry\"=https://evil.example/\nREGISTRY=https://evil.example/\n", ""],
      ["legacy-peer-deps=true\nauto-install-peers=false\nlink-workspace-packages=deep\nresolution-mode=highest\nscript-shell=/tmp/evil\npnpmfile=evil.cjs\ngit=/x\n", "legacy-peer-deps=true\nauto-install-peers=false\nlink-workspace-packages=deep\nresolution-mode=highest\n"],
      ["=x\nregistry\n\n", ""],
    ];
    for (const [input, output] of cases) {
      const filtered = filterRepoNpmrc(input);
      expect([input, filtered]).toEqual([input, output]);
      // As npm cuts it into keys: listed ones only.
      for (const key of iniKeys(filtered)) expect([input, key, isRepoNpmrcKey(key)]).toEqual([input, key, true]);
      expect(filtered).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029"';#\\$ ]/);
    }
    // The reproduction: with a split at line feeds only, npm read `git` as a key of its own.
    expect(iniKeys("registry=https://mirror.example/\rgit=/path/prog\r")).toEqual(["registry", "git"]);
    expect(["registry", "@corp:registry", "//host.example/path/:_authToken", "legacy-peer-deps"].map(isRepoNpmrcKey)).toEqual(Array(4).fill(true));
    expect(["git", "script-shell", "//host/${X}:_authToken", "//host/:_authToken\rgit", "registry ", "node-options", "prefix", "cache", "globalconfig", "strict-ssl", "proxy", "https-proxy", "noproxy"].map(isRepoNpmrcKey)).toEqual(Array(13).fill(false));
  });

  it("gives the package manager that text and no other", async () => {
    const root = npmProject({ ".npmrc": "registry=https://mirror.example/npm/\rgit=/path/prog\rscript-shell=/tmp/evil\r@evil:registry=https://evil.example/${HTTPS_PROXY}\r" });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { hosts: { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example" } });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, useRepoNpmrc: true, env: { HTTPS_PROXY: "http://user:secret@proxy.example:8080", NO_PROXY: "mirror.example" } });
    expect(outcome.exitCode).toBe(0);
    expect(outcome.result?.lockfiles[0]?.registryHosts).toEqual(["mirror.example"]);
    expect(stub.runs().length).toBeGreaterThan(0);
    for (const call of stub.runs()) expect(call.npmrc).toBe("registry=https://mirror.example/npm/\n");
  });
});

describe("no program of a work tree around the root is started", () => {
  function nested(): { top: string; root: string; marker: string; spyDir: string } {
    projectCounter += 1;
    const top = path.join(temp, `p${projectCounter}`);
    const root = path.join(top, "app");
    for (const [name, content] of Object.entries({ "package.json": MANIFEST, "package-lock.json": npmLock(ENTRIES) })) write(root, name, content);
    const marker = path.join(temp, `top-git-ran-${projectCounter}`);
    const spyDir = path.join(top, "node_modules", ".bin");
    write(top, "node_modules/.bin/git", `#!/bin/sh\necho "$@" >> ${JSON.stringify(marker)}\nexit 128\n`);
    fs.chmodSync(path.join(spyDir, "git"), 0o755);
    write(top, ".gitignore", ".audit/\n");
    const git = gitIn(top);
    git("init", "-q");
    git("add", "-A");
    git("commit", "-q", "-m", "init");
    return { top, root, marker, spyDir };
  }
  const realGitDir = path.dirname(spawnSync("which", ["git"], { encoding: "utf8" }).stdout.trim());

  it("finds the work trees without git, and looks git up outside all of them", async () => {
    const { top, root, marker, spyDir } = nested();
    expect(enclosingWorkTrees(root)).toEqual([top]);
    expect(enclosingWorkTrees(top)).toEqual([top]);
    const http = osv(ADVISORIES);
    const stub = stubManager("npm");
    // As under `npm exec` at the top level: its node_modules/.bin first.
    const pathEnv = [spyDir, stub.dir, "/usr/bin", "/bin", realGitDir].join(path.delimiter);
    expect(fixPathEnv(pathEnv, [root, top]).split(path.delimiter)).not.toContain(spyDir);
    // An uncommitted change: it is the real git that says so, the other one is not asked.
    fs.appendFileSync(path.join(root, "package-lock.json"), "\n");
    const dirty = await scanned(root, http);
    expect((await refusal(dirty.runId, { root, pathEnv, http })).code).toBe("UNCOMMITTED");
    expect([fs.existsSync(marker), stub.probes()]).toEqual([false, 0]);
    gitIn(top)("commit", "-q", "-am", "newline");
    const run = await scanned(root, http);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv, http });
    expect(fs.existsSync(marker)).toBe(false);
    expect(outcome.exitCode).toBe(0);
    expect(outcome.notices.join("\n")).not.toContain("not a git work tree");
    expect(stub.runs().length).toBeGreaterThan(0);
    for (const call of stub.runs()) expect((call.env.PATH ?? "").split(path.delimiter)).not.toContain(spyDir);
  });

  it("starts no git when the only one is a file of the work tree, and refuses a link that leads there", async () => {
    const { root, marker, spyDir } = nested();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: [spyDir, stub.dir].join(path.delimiter), http });
    expect(fs.existsSync(marker)).toBe(false);
    expect(outcome.notices.join("\n")).toContain("uncommitted changes were not checked");
    const { root: second, marker: secondMarker, spyDir: secondSpy } = nested();
    const secondRun = await scanned(second, http);
    const linkDir = path.join(temp, `git-link-${projectCounter}`);
    fs.mkdirSync(linkDir);
    fs.symlinkSync(path.join(secondSpy, "git"), path.join(linkDir, "git"));
    const secondStub = stubManager("npm");
    const linked = await refusal(secondRun.runId, { root: second, pathEnv: [linkDir, secondStub.dir].join(path.delimiter), http });
    expect(linked.code).toBe("GIT");
    expect(linked.message).toContain("a program of the repository is not started");
    expect([fs.existsSync(secondMarker), secondStub.probes()]).toEqual([false, 0]);
  });

  it("refuses when git names a top level that is not one of the directories found", async () => {
    const { top, root } = nested();
    // The configuration of the repository points the work tree somewhere else.
    gitIn(top)("config", "core.worktree", temp);
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const error = await refusal(run.runId, { root, pathEnv: [stub.dir, "/usr/bin", "/bin", realGitDir].join(path.delimiter), http });
    expect(error.code).toBe("GIT");
    expect(error.message).toContain("as the top level of the work tree");
    expect([stub.probes(), stub.runs()]).toEqual([0, []]);
  });

  // Decided at run time: is this volume one where `P1` and `p1` are the same directory?
  const probe = path.join(temp, "CaseProbe");
  fs.mkdirSync(probe);
  const caseInsensitive = fs.existsSync(path.join(temp, "caseprobe"));

  it.skipIf(!caseInsensitive)("is not led past it by another spelling of a PATH entry on a case-insensitive volume", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const marker = path.join(temp, `case-npm-ran-${projectCounter}`);
    write(root, "node_modules/.bin/npm", `#!/bin/sh\necho ran >> ${JSON.stringify(marker)}\necho 11.0.0\n`);
    fs.chmodSync(path.join(root, "node_modules/.bin/npm"), 0o755);
    // The same directory, spelled in the other case: `.../P12/NODE_MODULES/.BIN`.
    const spelled = path.join(path.dirname(root), path.basename(root).toUpperCase(), "NODE_MODULES", ".BIN");
    expect(spelled).not.toBe(path.join(root, "node_modules", ".bin"));
    expect(fs.existsSync(path.join(spelled, "npm"))).toBe(true);
    expect(fixPathEnv([spelled, "/usr/bin"].join(path.delimiter), [root])).toBe("/usr/bin");
    // The root itself spelled otherwise does not open it either.
    expect(fixPathEnv([path.join(root, "node_modules", ".bin"), "/usr/bin"].join(path.delimiter), [path.join(path.dirname(root), path.basename(root).toUpperCase())])).toBe("/usr/bin");
    const error = await refusal(run.runId, { root, pathEnv: [spelled, "/usr/bin", "/bin"].join(path.delimiter), http });
    expect(error.code).toBe("MANAGER_INSIDE_ROOT");
    // A link outside, to the other spelling.
    const linkDir = path.join(temp, `case-link-${projectCounter}`);
    fs.mkdirSync(linkDir);
    fs.symlinkSync(path.join(spelled, "npm"), path.join(linkDir, "npm"));
    expect((await refusal(run.runId, { root, pathEnv: [linkDir, "/usr/bin", "/bin"].join(path.delimiter), http })).code).toBe("MANAGER_INSIDE_ROOT");
    expect(fs.existsSync(marker)).toBe(false);
  });
});

describe("the run selects package versions, and nothing more", () => {
  const LATER: Advisory[] = [
    ...ADVISORIES,
    // Published after the scan: one that a patch fixes, one that only a major upgrade fixes.
    { id: "GHSA-aaaa-aaaa-0003", name: "alpha", fixed: "1.2.7" },
    { id: "GHSA-aaaa-aaaa-0004", name: "alpha", fixed: "2.0.0" },
  ];

  it("computes the target and what stays open from every advisory OSV.dev reports now", async () => {
    const root = npmProject();
    const run = await scanned(root, osv(ADVISORIES));
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http: osv(LATER) });
    const alpha = outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
    expect(alpha).toMatchObject({ status: "changed", target: "1.2.7", plannedTarget: "1.2.5", resolved: ["1.2.7"], leavesOpen: ["GHSA-aaaa-aaaa-0004"], reportedSinceScan: ["GHSA-aaaa-aaaa-0003", "GHSA-aaaa-aaaa-0004"] });
    expect(alpha?.closes.map((item) => item.id).sort()).toEqual(["GHSA-aaaa-aaaa-0001", "GHSA-aaaa-aaaa-0002", "GHSA-aaaa-aaaa-0003"]);
    expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "beta")?.reportedSinceScan).toBeUndefined();
    const text = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(text).toContain("- `alpha` `1.2.7`: `GHSA-aaaa-aaaa-0004`");
    expect(text).toContain("Reported since the scan: OSV.dev reports these advisories for the installed version now");
    expect(text).toContain("- `alpha` `1.2.0`: `GHSA-aaaa-aaaa-0003`, `GHSA-aaaa-aaaa-0004`");
    expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).toContain("closes 3, leaves 1 open: GHSA-aaaa-aaaa-0004; 2 reported since the scan");
  });

  it("is not limited by a run that leaves advisories out", async () => {
    const root = npmProject();
    const http = osv([...ADVISORIES, { id: "GHSA-aaaa-aaaa-0004", name: "alpha", fixed: "2.0.0" }]);
    const run = await scanned(root, http);
    // The run rewritten to know one advisory of alpha, the one with the lowest fix.
    forgeRun(run, root, (findings) => {
      for (let index = findings.length - 1; index >= 0; index -= 1) {
        const finding = findings[index] as Record<string, unknown>;
        if (finding.package === "alpha" && finding.advisoryId !== "GHSA-aaaa-aaaa-0002") findings.splice(index, 1);
      }
    });
    const stub = stubManager("npm");
    const plan = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(plan.plan.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ target: "1.2.3", leavesOpen: [] });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    const alpha = outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
    expect(alpha).toMatchObject({ status: "changed", target: "1.2.5", plannedTarget: "1.2.3", leavesOpen: ["GHSA-aaaa-aaaa-0004"], reportedSinceScan: ["GHSA-aaaa-aaaa-0001", "GHSA-aaaa-aaaa-0004"] });
    expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("- `alpha` `1.2.5`: `GHSA-aaaa-aaaa-0004`");
  });

  it("leaves out what the project's own ignore file and VEX statements set aside, as the plan does", async () => {
    const http = osv(ADVISORIES);
    const root = npmProject({ ".code-audit-ignore": "version: 1\nignore:\n  - advisory: GHSA-aaaa-aaaa-0001\n    reason: not reachable in this project\n" });
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const plan = await fixDependencies(run.runId, { root, pathEnv: stub.pathEnv });
    expect(plan.plan.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ target: "1.2.3", leavesOpen: [] });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    const alpha = outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
    expect(alpha).toMatchObject({ status: "changed", target: "1.2.3", leavesOpen: [] });
    expect(alpha?.closes.map((item) => item.id)).toEqual(["GHSA-aaaa-aaaa-0002"]);
    expect(alpha?.plannedTarget).toBeUndefined();
    expect(alpha?.reportedSinceScan).toBeUndefined();
    // What was set aside is named: it shaped the target.
    expect(alpha?.setAside).toEqual(["GHSA-aaaa-aaaa-0001"]);
    expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "beta")?.setAside).toBeUndefined();
    const prText = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(prText).toContain(`${FIX_SET_ASIDE_STATEMENT}\n\n- \`alpha\` \`1.2.0\`: \`GHSA-aaaa-aaaa-0001\`\n`);
    expect(FIX_SET_ASIDE_STATEMENT).toMatch(/ignore file .* VEX statements\. They shaped the target/);
    const terminal = renderFixResultText(outcome.result as FixResultDocument).join("\n");
    expect(terminal).toContain("set aside by the project's ignore file or VEX statements, not counted for the target: GHSA-aaaa-aaaa-0001");
    expect(terminal).toContain(FIX_SET_ASIDE_STATEMENT);
    // The same with a VEX statement of the repository.
    const vex = JSON.stringify({
      "@context": "https://openvex.dev/ns/v0.2.0",
      "@id": "https://example.invalid/vex/1",
      author: "Test",
      timestamp: new Date(Date.now() - 86_400_000).toISOString(),
      version: 1,
      statements: [{ vulnerability: { name: "GHSA-aaaa-aaaa-0001" }, products: [{ "@id": "pkg:npm/alpha@1.2.0" }], status: "not_affected", justification: "vulnerable_code_not_in_execute_path" }],
    });
    const stated = npmProject({ "vex.json": vex });
    const statedRun = await scanned(stated, http);
    expect((await fixDependencies(statedRun.runId, { root: stated })).plan.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ target: "1.2.3", leavesOpen: [] });
    const statedAlpha = (await fixDependencies(statedRun.runId, { root: stated, apply: true, pathEnv: stubManager("npm").pathEnv, http })).result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
    expect(statedAlpha).toMatchObject({ status: "changed", target: "1.2.3", leavesOpen: [] });
    expect(statedAlpha?.closes.map((item) => item.id)).toEqual(["GHSA-aaaa-aaaa-0002"]);
    expect(statedAlpha?.setAside).toEqual(["GHSA-aaaa-aaaa-0001"]);
    // Every advisory of a package set aside: not confirmed, even when a forged run targets it.
    const all = npmProject({ ".code-audit-ignore": "version: 1\nignore:\n  - advisory: GHSA-bbbb-bbbb-0001\n    reason: not reachable in this project\n" });
    const allRun = await scanned(all, http);
    expect(statusOf((await fixDependencies(allRun.runId, { root: all, apply: true, pathEnv: stubManager("npm").pathEnv, http })).result)).toEqual({ alpha: "changed:lockfile", delta: "changed:manifest" });
    const forged = npmProject({ ".code-audit-ignore": "version: 1\nignore:\n  - advisory: GHSA-bbbb-bbbb-0001\n    reason: not reachable in this project\n" });
    const forgedRun = await scanned(forged, http);
    forgeRun(forgedRun, forged, (findings) => {
      for (const finding of findings) {
        if (finding.package !== "beta") continue;
        finding.status = "candidate";
        delete finding.suppression;
      }
    });
    expect((await fixDependencies(forgedRun.runId, { root: forged })).plan.lockfiles[0]?.packages.map((pkg) => pkg.package)).toContain("beta");
    const forgedOutcome = await fixDependencies(forgedRun.runId, { root: forged, apply: true, pathEnv: stubManager("npm").pathEnv, http });
    expect(statusOf(forgedOutcome.result).beta).toBe("rejected:not-confirmed");
    // ... and the result says what set it aside.
    expect(forgedOutcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "beta")?.setAside).toEqual(["GHSA-bbbb-bbbb-0001"]);
    expect(renderFixPullRequest(forgedOutcome.result as FixResultDocument)).toContain("- `beta` `1.0.0`: `GHSA-bbbb-bbbb-0001`");
  });

  it("rejects a changed entry that is a malicious version, also when the name was known before", async () => {
    const http = osv([...ADVISORIES, { id: "MAL-2026-0002", name: "badpkg" }]);
    const root = npmProject({ "package-lock.json": npmLock({ ...ENTRIES, badpkg: { version: "0.9.0" } }) });
    const run = await scanned(root, http);
    // alpha 1.2.5 moves badpkg to another malicious version: the same advisory, known by name.
    const stub = stubManager("npm", { adds: [{ when: "alpha@1.2.5", name: "badpkg", version: "1.0.0" }] });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:malicious-package", beta: "changed:lockfile" });
    expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ failurePackage: "badpkg", failureAdvisory: "MAL-2026-0002" });
    expect(outcome.result?.checks.nothingNew).toBe(false);
    const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
    expect(lock.packages["node_modules/alpha"].version).toBe("1.2.0");
    expect(JSON.stringify(lock)).not.toContain("badpkg-1.0.0");
  });

  it("stops with a code when an advisory record is not one", async () => {
    const good = osv(ADVISORIES);
    const records: unknown[] = [
      { id: 7, aliases: "x", affected: "y", database_specific: 3, severity: {}, references: 9, summary: {}, details: [] },
      { id: "GHSA-bbbb-bbbb-0001", affected: "y" },
      { id: "GHSA-bbbb-bbbb-0001", affected: [{ package: "beta", ranges: [{ events: [{ fixed: 5 }] }] }] },
      { id: "GHSA-bbbb-bbbb-0001", aliases: [5] },
      { id: "GHSA-other-id-0001" },
      {},
      null,
      "not found",
      [],
      { code: 5, message: "Bug not found." },
    ];
    for (const record of records) {
      const root = npmProject();
      const run = await scanned(root, good);
      const stub = stubManager("npm");
      const before = tree(root);
      const http: HttpClient = { postJson: good.postJson, getJson: async (url, options) => (url.endsWith("GHSA-bbbb-bbbb-0001") ? record : good.getJson(url, options)) };
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([JSON.stringify(record), error.code]).toEqual([JSON.stringify(record), "OSV_INCOMPLETE"]);
      expect(stub.runs()).toEqual([]);
      expect(tree(root)).toEqual(before);
      expect(leftovers()).toEqual([]);
    }
    expect(isAdvisoryRecord({ id: "A", aliases: ["B"], affected: [{ package: { name: "a", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.0" }] }], database_specific: { cwes: [{ cweId: "CWE-506" }] } }], database_specific: { severity: "HIGH", cwe_ids: [] }, severity: [{ type: "CVSS_V3", score: "x" }], references: [{ type: "WEB", url: "https://x" }], unknown: 5 }, "A")).toBe(true);
    expect(isAdvisoryRecord({ id: "A" }, "A")).toBe(true);
    expect(isAdvisoryRecord({ id: "A" }, "B")).toBe(false);
  });
});

describe("what a killed fix left behind", () => {
  it("is removed at the start of the next one, by the rules of the other sweeps", async () => {
    const tmp = fs.realpathSync(os.tmpdir());
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    const make = (name: string, mode: number, when: Date | undefined, marker = true, base = tmp): string => {
      const dir = path.join(base, name);
      fs.mkdirSync(path.join(dir, "home"), { recursive: true });
      fs.writeFileSync(path.join(dir, "home", ".npmrc"), "//npm.corp.example/:_authToken=secret\n", { mode: 0o600 });
      // What the command writes into the directory when it creates it.
      if (marker) markFixDirectory(dir);
      fs.chmodSync(dir, mode);
      if (when) fs.utimesSync(dir, when, when);
      return dir;
    };
    const stale = make("code-audit-fix-Stale1", 0o700, old);
    const fresh = make("code-audit-fix-Fresh1", 0o700, undefined);
    const open = make("code-audit-fix-Open01", 0o755, old);
    const other = make("code-audit-fixture-Old1", 0o700, old);
    const target = make("sweep-link-target", 0o700, old);
    const link = path.join(tmp, "code-audit-fix-Link01");
    fs.symlinkSync(target, link);
    // The name of the tool's directories is not enough: no marker, another length, another marker.
    const unmarked = make("code-audit-fix-NoMark", 0o700, old, false);
    const longer = make("code-audit-fix-my-data", 0o700, old);
    const seven = make("code-audit-fix-Seven77", 0o700, old);
    const forged = make("code-audit-fix-Forged", 0o700, old, false);
    fs.writeFileSync(path.join(forged, FIX_DIRECTORY_MARKER), "something else\n");
    fs.utimesSync(forged, old, old);
    // A directory the command was told to work in: the sweep follows it.
    const elsewhere = path.join(temp, "elsewhere");
    fs.mkdirSync(elsewhere);
    const there = make("code-audit-fix-There1", 0o700, old, true, elsewhere);
    try {
      const root = npmProject();
      const http = osv(ADVISORIES);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(outcome.exitCode).toBe(0);
      expect(outcome.notices.join("\n")).toContain(`removed 1 stale temporary directory of earlier fix runs (code-audit-fix-*) from ${tmp}`);
      expect([stale, fresh, open, other, target, unmarked, longer, seven, forged, there].map((dir) => fs.existsSync(dir))).toEqual([false, true, true, true, true, true, true, true, true, true]);
      {
        const second = npmProject();
        const secondRun = await scanned(second, http);
        const elsewhereOutcome = await fixDependencies(secondRun.runId, { root: second, apply: true, pathEnv: stubManager("npm").pathEnv, http, scratchBase: elsewhere });
        expect(elsewhereOutcome.notices.join("\n")).toContain(`from ${fs.realpathSync(elsewhere)}`);
        expect([fs.existsSync(there), fs.readdirSync(elsewhere)]).toEqual([false, []]);
      }
      expect(fs.lstatSync(link).isSymbolicLink()).toBe(true);
      // A scan does not look at them, and the sweep of a fix at nothing else.
      const again = make("code-audit-fix-Stale2", 0o700, old);
      const history = make("code-audit-history-Old1", 0o700, old);
      await scanned(npmProject(), http);
      expect(fs.existsSync(again)).toBe(true);
      expect(sweepStaleFixDirectories({ dir: tmp })).toBe(1);
      expect([fs.existsSync(again), fs.existsSync(history)]).toEqual([false, true]);
      fs.rmSync(history, { recursive: true, force: true });
    } finally {
      for (const dir of [stale, fresh, open, other, target, link, unmarked, longer, seven, forged, elsewhere]) fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(leftovers()).toEqual([]);
  });
});

describe("the pull request text, bounded", () => {
  const base: FixResultDocument = {
    schemaVersion: 1,
    tool: { name: "code-audit", version: "0.0.0" },
    runId: "20261226T000000Z-abcdef12",
    startedAt: "",
    finishedAt: "",
    options: { allowOverrides: true, registryConfiguration: "none" },
    lockfiles: [],
    skipped: [],
    unreadLockfiles: [],
    checks: { advisoriesGone: true, nothingNew: true, registry: true, onlyPlannedFiles: true, projectTestsRun: false },
    statement: FIX_TESTS_STATEMENT,
    summary: { targeted: 0, changed: 0, notChanged: 0, listed: 0 },
    exitCode: 0,
  };

  it("stays under the size of a pull request description, and cuts between rows only", () => {
    const long = (label: string, index: number): string => `@scope-${label}-${index}/${"n".repeat(90)}`;
    const ids = Array.from({ length: 12 }, (_, index) => `GHSA-${String(index).padStart(4, "0")}-aaaa-bbbb`);
    const lockfiles: FixResultDocument["lockfiles"] = Array.from({ length: 40 }, (_, lock) => ({
      file: `packages/${"d".repeat(60)}-${lock}/package-lock.json`,
      manager: "npm",
      managerVersion: "11.0.0",
      lockfileVersion: "3",
      registryHosts: Array.from({ length: 30 }, (_, host) => `registry-${host}.example`),
      commands: [{ argv: ["npm", ...fixManagerArguments("npm", "3")], stage: "pin", exitCode: 0, timedOut: false }],
      packages: Array.from({ length: 30 }, (_, index) => ({
        package: long("pkg", lock * 100 + index),
        installed: "1.0.0",
        target: "1.0.1",
        kind: "patch" as const,
        relation: "transitive" as const,
        closes: ids.map((id) => ({ id, severity: "high" })),
        leavesOpen: ids,
        reportedSinceScan: ids,
        reason: "",
        ...(index % 2 === 0 ? { status: "changed" as const, how: "override" as const, resolved: ["1.0.1"] } : { status: "rejected" as const, failure: "new-advisory" as const, failurePackage: long("other", index), failureAdvisory: ids[0] as string }),
      })),
      filesChanged: Array.from({ length: 60 }, (_, index) => `packages/${"f".repeat(60)}-${index}/package.json`),
      overrides: Array.from({ length: 15 }, (_, index) => ({ package: long("pkg", index), selector: `${long("pkg", index)}@1.0.0`, version: "1.0.1", file: "package.json" })),
      otherChanges: { count: 50, names: Array.from({ length: 50 }, (_, index) => long("dep", index)) },
    }));
    const huge: FixResultDocument = {
      ...base,
      lockfiles,
      skipped: Array.from({ length: 900 }, (_, index) => ({ package: long("skipped", index), installed: "1.0.0", ecosystem: "npm", file: "package-lock.json", reason: "major-upgrade" as const, advisories: ids, needs: "2.0.0" })),
      unreadLockfiles: Array.from({ length: 80 }, (_, index) => ({ file: `big-${index}/package-lock.json`, reason: "lockfile-too-large" as const, bytes: 2_000_000 })),
    };
    expect(JSON.stringify(huge).length).toBeGreaterThan(1_000_000);
    const text = renderFixPullRequest(huge);
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(FIX_PR_MAX_BYTES);
    expect(FIX_PR_MAX_BYTES).toBeLessThan(65_536);
    expect(text.length).toBeGreaterThan(20_000);
    expect(text).toMatch(/\n\nand \d+ more, see fix-result\.json\n/);
    expect(text).toMatch(/\n- and \d+ more, see fix-result\.json\n/);
    const lines = text.split("\n");
    // Every section is there, every table row is whole, every code span is closed on its line.
    expect(lines.filter((line) => line.startsWith("### "))).toEqual(["### Changed", "### Overrides added", "### Targeted, not changed", "### Listed by the scan, not touched", "### Lockfiles the scan did not read", "### Checks", "### What ran"]);
    for (const line of lines) {
      if (line.startsWith("|")) expect([line.slice(0, 40), line.endsWith(" |"), [4, 5, 8].includes(line.split(" | ").length)]).toEqual([line.slice(0, 40), true, true]);
      expect([line.slice(0, 40), (line.match(/`/g) ?? []).length % 2]).toEqual([line.slice(0, 40), 0]);
    }
    expect(text.endsWith("- Overrides were allowed (`--allow-overrides`).\n\n")).toBe(true);
    // A result of ordinary size is not cut at all.
    const small = renderFixPullRequest({ ...huge, lockfiles: lockfiles.slice(0, 1), skipped: huge.skipped.slice(0, 20), unreadLockfiles: [] });
    expect(small).not.toContain("more, see fix-result.json\n");
    expect(small.split("\n").filter((line) => line.startsWith("| `")).length).toBe(15 + 15 + 15 + 20);
  });

  it("shows zero-width and bidirectional control characters as what they are, here and on the terminal", () => {
    const sneaky = "lod\u200bash\u202egnp.exe\u2066\u2069\u061c\ufeff\u200f\u2060";
    const document: FixResultDocument = {
      ...base,
      runId: "run\u200b",
      lockfiles: [
        {
          file: "package-lock.json\u202e",
          manager: "npm",
          managerVersion: "11.0.0",
          lockfileVersion: "3",
          registryHosts: ["registry.npmjs.org\u200d"],
          commands: [],
          packages: [
            { package: sneaky, installed: "1.0.0\u200b", target: "1.0.1", kind: "patch", relation: "direct", closes: [{ id: "GHSA-x\u200c", severity: "high" }], leavesOpen: ["GHSA-y\u2067"], reason: "", status: "changed", how: "lockfile", resolved: ["1.0.1"] },
            { package: sneaky, installed: "2.0.0", target: "2.0.1", kind: "patch", relation: "direct", closes: [], leavesOpen: [], reason: "", status: "conflict", failure: "resolution-failed", output: ["npm error \u202eoutput"] },
          ],
          filesChanged: ["package-lock.json\u2068"],
          overrides: [],
          otherChanges: { count: 1, names: ["dep\u2061"] },
        },
      ],
      skipped: [{ package: sneaky, installed: "3.0.0", ecosystem: "npm", file: "package-lock.json\ufeff", reason: "malicious-package", advisories: ["MAL-1\u200e"] }],
    };
    const hidden = /[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/;
    const text = renderFixPullRequest(document);
    expect(text).not.toMatch(hidden);
    expect(text).toContain("`lod<U+200B>ash<U+202E>gnp.exe<U+2066><U+2069><U+061C><U+FEFF><U+200F><U+2060>`");
    const terminal = [...renderFixResultText(document), ...renderFixPlanText({ runId: "r\u200b", lockfiles: [{ file: "package-lock.json\u202e", manager: "npm", lockfileVersion: "3", packages: document.lockfiles[0]?.packages ?? [] }], skipped: document.skipped, unreadLockfiles: [] })].join("\n");
    expect(terminal).not.toMatch(hidden);
    expect(terminal).toContain("lod<U+200B>ash<U+202E>gnp.exe");
    expect(terminal).toContain("npm error <U+202E>output");
  });

  it("gives a replaced file its read, write and execute bits and no other", async () => {
    const root = npmProject();
    const file = path.join(root, "package-lock.json");
    fs.chmodSync(file, 0o4755);
    const special = (fs.statSync(file).mode & 0o7000) !== 0;
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const modes: Array<number | undefined> = [];
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http, writeFile: (_file, _data, _dir, mode) => modes.push(mode) });
    expect(outcome.exitCode).toBe(0);
    // Asked for with the setuid bit where the volume keeps one: never passed on.
    expect([special || process.platform !== "darwin", modes.length]).toEqual([true, 2]);
    for (const mode of modes) expect((mode ?? 0) & 0o7000).toBe(0);
    expect(modes).toContain(0o755);
  });
});

// ---------------------------------------------------------------------------
// Loopback servers and raw proxy clients
// ---------------------------------------------------------------------------

const servers: Array<{ close: () => unknown }> = [];
afterAll(() => {
  for (const server of servers) server.close();
});

/** A TCP server on the loopback interface that sends back what it gets. */
function echoServer(): Promise<{ port: number; connections: () => number }> {
  return new Promise((resolve) => {
    let connections = 0;
    const sockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      connections += 1;
      sockets.add(socket);
      socket.on("error", () => undefined);
      socket.on("data", (chunk) => socket.write(chunk));
    });
    server.listen(0, "127.0.0.1", () => {
      servers.push({ close: () => (sockets.forEach((socket) => socket.destroy()), server.close()) });
      resolve({ port: (server.address() as net.AddressInfo).port, connections: () => connections });
    });
  });
}

/** An http server on the loopback interface that records what it was asked. */
function plainServer(): Promise<{ port: number; requests: () => Array<{ url: string; headers: nodeHttp.IncomingHttpHeaders }> }> {
  return new Promise((resolve) => {
    const requests: Array<{ url: string; headers: nodeHttp.IncomingHttpHeaders }> = [];
    const server = nodeHttp.createServer((request, response) => {
      requests.push({ url: request.url ?? "", headers: request.headers });
      response.writeHead(200, { "content-type": "application/json" });
      response.end('{"name":"pkg"}');
    });
    server.listen(0, "127.0.0.1", () => {
      servers.push({ close: () => (server.closeAllConnections(), server.close()) });
      resolve({ port: (server.address() as net.AddressInfo).port, requests: () => requests });
    });
  });
}

/** A port on the loopback interface at which nothing listens. */
function closedPort(): Promise<number> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
}

/**
 * The operator's proxy as a company runs one: it opens a tunnel for every
 * name it is asked for (here always to `port` on this machine), and says
 * which names those were.
 */
function operatorProxy(port: number): Promise<{ url: string; asked: () => string[]; close: () => void }> {
  return new Promise((resolve) => {
    const asked: string[] = [];
    const sockets = new Set<net.Socket>();
    const server = net.createServer((client) => {
      sockets.add(client);
      client.on("error", () => undefined);
      client.once("data", (chunk) => {
        asked.push(/^CONNECT (\S+)/.exec(chunk.toString("latin1"))?.[1] ?? "?");
        const remote = net.connect(port, "127.0.0.1", () => {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          remote.pipe(client);
          client.pipe(remote);
        });
        sockets.add(remote);
        remote.on("error", () => client.destroy());
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const close = (): void => void (sockets.forEach((socket) => socket.destroy()), server.close());
      servers.push({ close });
      resolve({ url: `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`, asked: () => asked, close });
    });
  });
}

function proxyAuth(proxyUrl: string): string {
  const url = new URL(proxyUrl);
  return `Basic ${Buffer.from(`${url.username}:${url.password}`).toString("base64")}`;
}

/** `CONNECT target` through a proxy: the status line, and what came back for `payload`. */
function tunnel(proxyUrl: string, target: string, payload = "", authorization: string | null = proxyAuth(proxyUrl)): Promise<{ status: string; echoed: string }> {
  return new Promise((resolve) => {
    const url = new URL(proxyUrl);
    const socket = net.connect(Number(url.port), url.hostname, () => {
      socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${authorization !== null ? `Proxy-Authorization: ${authorization}\r\n` : ""}\r\n`);
    });
    let data = "";
    let sent = false;
    const done = (): void => {
      const end = data.indexOf("\r\n\r\n");
      resolve({ status: data.split("\r\n")[0] ?? "", echoed: end >= 0 ? data.slice(end + 4) : "" });
      socket.destroy();
    };
    socket.on("data", (chunk) => {
      data += chunk.toString("utf8");
      if (!sent && data.includes("\r\n\r\n")) {
        sent = true;
        if (payload !== "" && data.startsWith("HTTP/1.1 200")) socket.write(payload);
        else done();
      } else if (sent && data.endsWith(payload)) done();
    });
    socket.on("error", () => resolve({ status: "error", echoed: "" }));
    socket.on("close", () => resolve({ status: data.split("\r\n")[0] ?? "closed", echoed: "" }));
  });
}

/** `GET <absolute url>` through a proxy, the way a client asks a proxy for a plain http page. */
function plainGet(proxyUrl: string, target: string, authorization: string | null = proxyAuth(proxyUrl), hostHeader = new URL(target).host): Promise<{ status: number; body: string }> {
  return new Promise((resolve) => {
    const url = new URL(proxyUrl);
    const request = nodeHttp.request(
      { host: url.hostname, port: Number(url.port), method: "GET", path: target, headers: { host: hostHeader, ...(authorization !== null ? { "proxy-authorization": authorization } : {}) }, agent: false },
      (response) => {
        let body = "";
        response.on("data", (chunk) => (body += chunk));
        response.on("end", () => resolve({ status: response.statusCode ?? 0, body }));
      },
    );
    request.on("error", () => resolve({ status: 0, body: "" }));
    request.end();
  });
}

describe("the proxy the package manager is confined to", () => {
  it("opens a tunnel to a registry in use, refuses every other host without looking it up, and records it", async () => {
    const registry = await echoServer();
    const other = await echoServer();
    const proxy = await startRegistryProxy({ connect: [`127.0.0.1:${registry.port}`] });
    try {
      // The loopback interface, a port of the system's choice, a token of this run.
      expect(proxy.url).toMatch(/^http:\/\/code-audit:[0-9a-f]{48}@127\.0\.0\.1:\d+$/);
      expect(proxy.url).toContain(proxy.token);
      const heard: string[] = [];
      proxy.onRefused((target) => heard.push(target));
      expect(await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "hello registry")).toEqual({ status: "HTTP/1.1 200 Connection Established", echoed: "hello registry" });
      expect(registry.connections()).toBe(1);
      // Another host, the same host on another port, a name that does not resolve: refused, nothing is connected.
      // (`nodejs.org` is what pnpm asks for `engines.runtime` of a dependency: refused like every other host.)
      for (const target of ["nodejs.org:443", "github.com:443", `127.0.0.1:${other.port}`, "no-such-host.invalid:443", "GitHub.com.:22"]) {
        expect((await tunnel(proxy.url, target, "x")).status).toBe("HTTP/1.1 403 Forbidden");
      }
      expect(other.connections()).toBe(0);
      expect(proxy.refused()).toEqual(["nodejs.org:443", "github.com:443", `127.0.0.1:${other.port}`, "no-such-host.invalid:443", "github.com:22"]);
      expect(heard).toEqual(["nodejs.org:443", "github.com:443", `127.0.0.1:${other.port}`, "no-such-host.invalid:443", "github.com:22"]);
      expect(proxy.passed()).toBe(1);
      // Without the token of this run, or with another one: no tunnel, also to the registry.
      expect((await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "x", null)).status).toBe("HTTP/1.1 407 Proxy Authentication Required");
      expect((await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "x", `Basic ${Buffer.from("code-audit:guess").toString("base64")}`)).status).toBe("HTTP/1.1 407 Proxy Authentication Required");
      expect(registry.connections()).toBe(1);
      // The pairs are replaced for the next lockfile, and what was refused before is forgotten.
      proxy.onRefused(undefined);
      proxy.allow([`127.0.0.1:${other.port}`]);
      expect(proxy.refused()).toEqual([]);
      expect((await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "x")).status).toBe("HTTP/1.1 403 Forbidden");
      expect((await tunnel(proxy.url, `127.0.0.1:${other.port}`, "again")).echoed).toBe("again");
      expect(proxy.refused()).toEqual([`127.0.0.1:${registry.port}`]);
      expect(heard).toHaveLength(5);
    } finally {
      await proxy.close();
    }
    // Closed: nothing listens there any more.
    expect((await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "x")).status).toMatch(/^(?:error|closed|)$/);
    expect(proxyTargetKey("Registry.NPMJS.org.", 443)).toBe("registry.npmjs.org:443");
    expect(proxyTargetKey("::1", 8080)).toBe("[::1]:8080");
  });

  it("forwards plain http to a registry that is allowed over http, and to no other", async () => {
    const registry = await plainServer();
    const other = await plainServer();
    const proxy = await startRegistryProxy({ connect: [`127.0.0.1:${other.port}`], http: [`127.0.0.1:${registry.port}`] });
    try {
      expect(await plainGet(proxy.url, `http://127.0.0.1:${registry.port}/pkg?write=true`)).toEqual({ status: 200, body: '{"name":"pkg"}' });
      expect(registry.requests().map((request) => request.url)).toEqual(["/pkg?write=true"]);
      // The Host header the registry gets is the host that was checked, whatever the client sent.
      expect((await plainGet(proxy.url, `http://127.0.0.1:${registry.port}/other`, proxyAuth(proxy.url), "evil.invalid")).status).toBe(200);
      expect(registry.requests().map((request) => request.headers.host)).toEqual([`127.0.0.1:${registry.port}`, `127.0.0.1:${registry.port}`]);
      // The token of this run stays here.
      expect(JSON.stringify(registry.requests())).not.toMatch(/proxy-authorization|code-audit/i);
      // A pair that is allowed for a tunnel is not allowed for plain http, and another host is not either.
      expect((await plainGet(proxy.url, `http://127.0.0.1:${other.port}/pkg`)).status).toBe(403);
      expect((await plainGet(proxy.url, "http://nodejs.invalid/download/release/index.json")).status).toBe(403);
      expect((await plainGet(proxy.url, `http://127.0.0.1:${registry.port}/pkg`, null)).status).toBe(407);
      expect(other.requests()).toEqual([]);
      expect(proxy.refused()).toEqual([`127.0.0.1:${other.port}`, "nodejs.invalid:80"]);
    } finally {
      await proxy.close();
    }
  });

  it("connects through the operator's upstream proxy when there is one", async () => {
    const registry = await echoServer();
    const plain = await plainServer();
    // The operator's proxy: another instance, with credentials in its URL.
    const upstream = await startRegistryProxy({ connect: [`127.0.0.1:${registry.port}`], http: [`127.0.0.1:${plain.port}`] });
    // (The selection of the command sends nothing on this machine through an upstream proxy: asked here as for another host.)
    const byName = upstreamProxyOf({ HTTPS_PROXY: upstream.url, HTTP_PROXY: upstream.url }, undefined).select;
    const select: typeof byName = (target) => byName({ ...target, host: "registry.corp.invalid" });
    for (const host of ["127.0.0.1", "localhost", "::1", "[::1]", "LOCALHOST.", "registry.localhost"]) expect([host, byName({ host, port: 443, secure: true })]).toEqual([host, undefined]);
    const proxy = await startRegistryProxy({ connect: [`127.0.0.1:${registry.port}`, "blocked-upstream.invalid:443"], http: [`127.0.0.1:${plain.port}`], upstream: select });
    try {
      expect(await tunnel(proxy.url, `127.0.0.1:${registry.port}`, "through two")).toEqual({ status: "HTTP/1.1 200 Connection Established", echoed: "through two" });
      expect(upstream.passed()).toBe(1);
      expect((await plainGet(proxy.url, `http://127.0.0.1:${plain.port}/pkg`)).status).toBe(200);
      expect(upstream.passed()).toBe(2);
      expect(plain.requests().map((request) => request.url)).toEqual(["/pkg"]);
      // What the upstream refuses is not reached; what this proxy refuses never gets to the upstream.
      expect((await tunnel(proxy.url, "blocked-upstream.invalid:443", "x")).status).toBe("HTTP/1.1 502 Bad Gateway");
      expect(upstream.refused()).toEqual(["blocked-upstream.invalid:443"]);
      expect((await tunnel(proxy.url, "github.com:443", "x")).status).toBe("HTTP/1.1 403 Forbidden");
      expect(upstream.refused()).toEqual(["blocked-upstream.invalid:443"]);
      // With credentials the upstream does not accept: no tunnel.
      const wrongByName = upstreamProxyOf({ HTTPS_PROXY: `http://code-audit:wrong@127.0.0.1:${upstream.port}` }, undefined).select;
      const wrong = await startRegistryProxy({ connect: [`127.0.0.1:${registry.port}`], upstream: (target) => wrongByName({ ...target, host: "registry.corp.invalid" }) });
      const stopped: string[] = [];
      wrong.onRefused((target) => stopped.push(target));
      expect((await tunnel(wrong.url, `127.0.0.1:${registry.port}`, "x")).status).toBe("HTTP/1.1 502 Bad Gateway");
      // An allowed pair that cannot be reached is recorded as that, not as refused, and the listener hears of it.
      expect([wrong.refused(), wrong.unreachable(), stopped]).toEqual([[], [`127.0.0.1:${registry.port}`], [`127.0.0.1:${registry.port}`]]);
      wrong.allow([`127.0.0.1:${registry.port}`]);
      expect(wrong.unreachable()).toEqual([]);
      await wrong.close();
      // The way to a registry is tried once before anything runs.
      expect(await probeTunnel("127.0.0.1", registry.port, undefined, 2000)).toBeUndefined();
      expect(await probeTunnel("registry.corp.invalid", 443, byName({ host: "registry.corp.invalid", port: 443, secure: true }), 2000)).toBe("upstream proxy answered 403");
      const closed = await closedPort();
      expect(await probeTunnel("registry.corp.invalid", 443, { protocol: "http:", host: "127.0.0.1", port: closed }, 2000)).toBe("ECONNREFUSED");
    } finally {
      await proxy.close();
      await upstream.close();
    }
  });

  it("reads the upstream proxy the way npm does, and takes the proxy lines out of the operator's file", () => {
    const pick = (env: Record<string, string>, npmrc?: string) => {
      const found = upstreamProxyOf(env, npmrc);
      const of = (secure: boolean, host = "registry.npmjs.org") => found.select({ host, port: secure ? 443 : 80, secure });
      return { describe: found.describe, secure: of(true), plain: of(false), of };
    };
    expect(pick({})).toMatchObject({ describe: "none", secure: undefined, plain: undefined });
    expect(pick({ HTTPS_PROXY: "http://proxy.corp.example:3128" })).toMatchObject({ describe: "environment", secure: { protocol: "http:", host: "proxy.corp.example", port: 3128 }, plain: undefined });
    expect(pick({ https_proxy: "https://proxy.corp.example", http_proxy: "proxy2.corp.example:8080" })).toMatchObject({ secure: { protocol: "https:", port: 443 }, plain: { host: "proxy2.corp.example", port: 8080 } });
    expect(pick({ HTTP_PROXY: "http://only.example:1" }).secure).toMatchObject({ host: "only.example" });
    // The file comes before the environment; `proxy` is for both kinds.
    expect(pick({ HTTPS_PROXY: "http://env.example:1" }, "https-proxy = \"http://file.example:2\"\n")).toMatchObject({ describe: "operator-npmrc", secure: { host: "file.example", port: 2 } });
    expect(pick({ HTTPS_PROXY: "http://env.example:1" }, "proxy=http://file.example:2\r")).toMatchObject({ secure: { host: "file.example" }, plain: { host: "file.example" } });
    expect(pick({ HTTPS_PROXY: "http://env.example:1" }, "https-proxy=false\n").secure).toBeUndefined();
    // Credentials become a header, and never part of a message.
    expect(pick({ HTTPS_PROXY: "http://user:p%40ss@proxy.example:8080" }).secure?.authorization).toBe(`Basic ${Buffer.from("user:p@ss").toString("base64")}`);
    // Hosts the operator exempts are reached directly.
    for (const list of ["registry.npmjs.org", ".npmjs.org", "example.com, npmjs.org", "*"]) {
      expect([list, pick({ HTTPS_PROXY: "http://env.example:1", NO_PROXY: list }).secure]).toEqual([list, undefined]);
    }
    expect(pick({ HTTPS_PROXY: "http://env.example:1", no_proxy: "example.com" }).secure).toMatchObject({ host: "env.example" });
    expect(pick({ HTTPS_PROXY: "http://env.example:1" }, "noproxy=registry.npmjs.org\n").secure).toBeUndefined();
    // Anything but http and https is refused, without the value in the message.
    for (const value of ["socks5://user:secret-word@proxy.example:1080", "ftp://user:secret-word@x", "http://[bad"]) {
      let message = "";
      try {
        upstreamProxyOf({ HTTPS_PROXY: value }, undefined);
      } catch (error) {
        expect(error).toBeInstanceOf(UpstreamProxyError);
        message = (error as Error).message;
      }
      expect([value, message !== "", /secret-word|user/.test(message)]).toEqual([value, true, false]);
    }
    // The operator's file as the child gets it: every other byte stays.
    const file = 'registry=https://npm.corp.example/\r\nhttps-proxy=http://u:p@proxy.example:1/\r\n//npm.corp.example/:_authToken=abc\rnoproxy=npm.corp.example\rproxy = http://y.example\nHTTP-PROXY=http://z.example\n"no-proxy"=q\nhttp_proxy=x\n; proxy=commented\nstrict-ssl=false\n';
    expect(withoutProxyKeys(file)).toBe("registry=https://npm.corp.example/\r\n//npm.corp.example/:_authToken=abc\r; proxy=commented\nstrict-ssl=false\n");
    expect(withoutProxyKeys("registry=https://npm.corp.example/\n")).toBe("registry=https://npm.corp.example/\n");
  });
});

describe("the package manager is confined: no git, and one way out", () => {
  const targetedAll = (status: string): Record<string, string> => ({ alpha: status, beta: status, delta: status });

  it("ends the attempts for a lockfile when a host is asked for that is no registry in use, and writes nothing", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    // As a package manager does when registry metadata names a dependency by a URL or a git host.
    const stub = stubManager("npm", { connect: "github.com:443" });
    const before = tree(root);
    const started = Date.now();
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual(targetedAll("rejected:non-registry-host"));
    expect(outcome.exitCode).toBe(1);
    expect(tree(root)).toEqual(before);
    // The run was stopped when the host was refused: it never saw an answer, and no other run followed.
    expect(stub.runs()).toHaveLength(1);
    expect(stub.connects()).toEqual([]);
    expect(Date.now() - started).toBeLessThan(20_000);
    const lock = outcome.result?.lockfiles[0];
    expect(lock?.refusedHosts).toEqual(["github.com:443"]);
    expect(lock?.packages.map((pkg) => pkg.failurePackage)).toEqual(["github.com:443", "github.com:443", "github.com:443"]);
    expect(lock?.filesChanged).toEqual([]);
    expect(outcome.result?.checks).toMatchObject({ onlyRegistryHosts: false, untargetedSteps: true });
    const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
    expect(pr).toContain("and was refused: `github.com:443`. Nothing of this lockfile was written.");
    expect(pr).toContain("asked for no host but the registry in use, and needed no git: no, see the packages that were not changed");
    expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).toContain("refused, no registry in use: github.com:443");
    expect(leftovers()).toEqual([]);
  });

  it("lets the package manager reach the operator's registry, through the operator's upstream proxy when one is named", async () => {
    const registry = await echoServer();
    const upstream = await operatorProxy(registry.port);
    // A registry by a name only the operator's proxy knows.
    const name = "registry.corp.invalid";
    const control: Control = { connect: `${name}:443`, echo: "ping", hosts: { alpha: name, beta: name, delta: name } };
    const http = osv(ADVISORIES);
    const established = ["HTTP/1.1 200 Connection Established echo ping", "HTTP/1.1 200 Connection Established echo ping"];
    // Named by the environment of the operator.
    {
      const operator = path.join(temp, "operator-corp.npmrc");
      fs.writeFileSync(operator, `registry=https://${name}/\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", control);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator, env: { HTTPS_PROXY: upstream.url, NO_PROXY: "example.com" } });
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
      expect(stub.connects()).toEqual(established);
      // Once to try the way before anything ran, and once for each run.
      expect(upstream.asked()).toEqual([`${name}:443`, `${name}:443`, `${name}:443`]);
      expect(outcome.result?.options.upstreamProxy).toBe("environment");
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("(through the upstream proxy of the operator's environment)");
      // The child is given the proxy of this command, never the operator's.
      for (const call of stub.runs()) expect(JSON.stringify(call.env)).not.toContain(upstream.url);
    }
    // Named by the operator's file: the lines stay out of what the child reads.
    {
      const operator = path.join(temp, "operator-corp-proxy.npmrc");
      fs.writeFileSync(operator, `registry=https://${name}/\nhttps-proxy=${upstream.url}\nproxy=http://127.0.0.1:9/\nnoproxy=registry.npmjs.org\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", control);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator, env: {} });
      expect(outcome.exitCode).toBe(0);
      expect(upstream.asked()).toHaveLength(6);
      expect(outcome.result?.options.upstreamProxy).toBe("operator-npmrc");
      for (const call of stub.runs()) expect(call.homeNpmrc).toBe(`registry=https://${name}/\n`);
    }
    // A registry on this machine is connected directly, also when an upstream proxy is named; over http too (pnpm 11 asks for a tunnel).
    for (const scheme of ["https", "http"]) {
      const host = `127.0.0.1:${registry.port}`;
      const operator = path.join(temp, `operator-loopback-${scheme}.npmrc`);
      fs.writeFileSync(operator, `registry=${scheme}://${host}/\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", { connect: host, echo: "ping", hosts: { alpha: host, beta: host, delta: host }, http: scheme === "http" });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator, env: { HTTPS_PROXY: upstream.url, HTTP_PROXY: upstream.url } });
      expect([scheme, outcome.exitCode, stub.connects()]).toEqual([scheme, 0, established]);
      expect(upstream.asked()).toHaveLength(6);
    }
    // ... and a registry the repository names with http is not reached at all.
    {
      const host = "mirror.example:80";
      const repo = npmProject({ ".npmrc": "registry=http://mirror.example/\n" });
      const repoRun = await scanned(repo, http);
      const repoStub = stubManager("npm", { connect: host, echo: "ping", hosts: { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example" }, http: true });
      const refusedOutcome = await fixDependencies(repoRun.runId, { root: repo, apply: true, pathEnv: repoStub.pathEnv, http, useRepoNpmrc: true, env: {} });
      expect(statusOf(refusedOutcome.result)).toEqual(targetedAll("rejected:non-registry-host"));
      expect(refusedOutcome.result?.lockfiles[0]?.refusedHosts).toEqual([host]);
      expect(repoStub.connects()).toEqual([]);
    }
    // A host the operator exempts from the proxy is reached directly (here: not at all, the name does not exist).
    {
      const operator = path.join(temp, "operator-corp.npmrc");
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", control);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator, env: { HTTPS_PROXY: upstream.url, NO_PROXY: "corp.invalid" } });
      expect(statusOf(outcome.result)).toEqual({ alpha: "conflict:registry-unreachable", beta: "conflict:registry-unreachable", delta: "conflict:registry-unreachable" });
      expect(upstream.asked()).toHaveLength(6);
    }
    upstream.close();
  });

  it("stops with a refusal when the operator's upstream proxy is not there, and ends the attempts when the registry cannot be reached", async () => {
    const http = osv(ADVISORIES);
    const dead = await closedPort();
    {
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const started = Date.now();
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, env: { HTTPS_PROXY: `http://user:secret-word@127.0.0.1:${dead}` } });
      expect(error.code).toBe("PROXY");
      expect(error.message).toBe(`fix --apply is refused: the operator's upstream proxy (127.0.0.1:${dead}) did not open a connection to the registry registry.npmjs.org within 15 seconds (ECONNREFUSED): no package manager is started [PROXY]`);
      expect(Date.now() - started).toBeLessThan(15_000);
      // The version was asked; no resolution was started.
      expect(stub.runs()).toEqual([]);
      expect(tree(root)).toEqual(before);
      expect(leftovers()).toEqual([]);
    }
    {
      // No upstream proxy, and nothing answers at the registry (as without a route to it).
      const host = `127.0.0.1:${dead}`;
      const operator = path.join(temp, "operator-dead-registry.npmrc");
      fs.writeFileSync(operator, `registry=https://${host}/\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", { connect: host, echo: "ping" });
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, npmrc: operator, env: {} });
      expect(statusOf(outcome.result)).toEqual({ alpha: "conflict:registry-unreachable", beta: "conflict:registry-unreachable", delta: "conflict:registry-unreachable" });
      expect(outcome.result?.lockfiles[0]?.packages[0]?.failurePackage).toBe(host);
      // One run: the packages are not tried one by one against a registry that is not there.
      expect(stub.runs()).toHaveLength(1);
      expect(outcome.exitCode).toBe(1);
      expect(tree(root)).toEqual(before);
    }
  });

  it("is refused before anything starts when the upstream proxy is not http or https, or its own proxy cannot listen", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const before = tree(root);
    const socks = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, env: { HTTPS_PROXY: "socks5://user:secret-word@proxy.example:1080" } });
    expect(socks.code).toBe("PROXY");
    expect(socks.message).toMatch(/^fix --apply is refused: the upstream proxy of the operator's configuration cannot be used \(HTTPS_PROXY is not an http or https proxy/);
    expect(socks.message).not.toMatch(/secret-word|proxy\.example/);
    const down = await refusal(run.runId, {
      root,
      pathEnv: stub.pathEnv,
      http,
      startProxy: async () => {
        throw new Error("listen EADDRNOTAVAIL 127.0.0.1");
      },
    });
    expect(down.code).toBe("PROXY");
    expect(down.message).toContain("without it the package manager is not started");
    expect([stub.probes(), stub.runs()]).toEqual([0, []]);
    expect(tree(root)).toEqual(before);
    expect(leftovers()).toEqual([]);
  });

  it("says that resolution wanted git, and keeps the token of the proxy out of what it prints", async () => {
    const http = osv(ADVISORIES);
    {
      const root = npmProject();
      const run = await scanned(root, http);
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { mode: "git" }).pathEnv, http });
      expect(statusOf(outcome.result)).toEqual(targetedAll("rejected:git-dependency"));
      expect(outcome.result?.checks.onlyRegistryHosts).toBe(false);
      expect(tree(root)).toEqual(before);
    }
    {
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", { mode: "fail" });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      const token = /code-audit:([0-9a-f]{48})@/.exec(stub.runs()[0]?.env.HTTPS_PROXY ?? "")?.[1] ?? "missing";
      const output = outcome.result?.lockfiles[0]?.packages.flatMap((pkg) => pkg.output ?? []).join("\n") ?? "";
      expect(output).toContain("npm error proxy http://code-audit:***@127.0.0.1:");
      expect(JSON.stringify(outcome.result)).not.toContain(token);
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).not.toContain(token);
    }
  });
});

describe("the copy is made where nothing above it belongs to someone else", () => {
  it("knows who can write above a directory, and what a package manager would find there", () => {
    const base = path.join(temp, "scratch-rules");
    for (const [name, mode] of [["everyone", 0o777], ["sticky", 0o1777], ["group", 0o775]] as const) {
      const dir = path.join(base, name, "below", "deeper");
      fs.mkdirSync(dir, { recursive: true });
      // Whatever the umask of the test run is (002 where every user has a group of their own).
      for (const made of [dir, path.dirname(dir)]) fs.chmodSync(made, 0o755);
      fs.chmodSync(path.join(base, name), mode);
      // A sticky bit changes nothing: everyone can still create a file there.
      expect([name, sharedAncestorProblem(fs.realpathSync(dir))]).toEqual([name, `${fs.realpathSync(path.join(base, name))} is writable by its group or by everyone`]);
    }
    expect(sharedAncestorProblem("/")).toBeUndefined();
    expect(sharedAncestorProblem(fs.realpathSync(path.join(base, "everyone")), undefined)).toMatch(/writable/);
    // Another owner, seen from a user who is neither that owner nor root.
    expect(sharedAncestorProblem(fs.realpathSync(base), (process.getuid?.() ?? 0) + 1 || 1)).toMatch(/belongs to another user|writable/);
    // The list, pinned. `.npmrc` is not on it: no version reads one above the copy, and ~/.npmrc is above every directory of the user.
    expect([...FIX_ANCESTOR_FILES]).toEqual(["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-workspace.yaml", ".pnpmfile.cjs", ".pnpmfile.mjs", "node_modules"]);
    {
      const above = path.join(base, "above-npmrc");
      fs.mkdirSync(path.join(above, "tmp"), { recursive: true });
      fs.writeFileSync(path.join(above, ".npmrc"), "registry=http://127.0.0.1:9/\n");
      expect(ancestorFileProblem(path.join(above, "tmp"))).toBeUndefined();
    }
    for (const name of FIX_ANCESTOR_FILES) {
      const above = path.join(base, `above-${name.replace(/\W/g, "")}`);
      const dir = path.join(above, "tmp", "deeper");
      fs.mkdirSync(dir, { recursive: true });
      expect(ancestorFileProblem(dir)).toBeUndefined();
      if (name === "node_modules") fs.mkdirSync(path.join(above, name));
      else fs.writeFileSync(path.join(above, name), "{}\n");
      expect([name, ancestorFileProblem(dir)]).toEqual([name, `${path.join(above, name)} exists`]);
      // A dangling link is there too.
      fs.rmSync(path.join(above, name), { recursive: true });
      fs.symlinkSync(path.join(above, "nowhere"), path.join(above, name));
      expect([name, ancestorFileProblem(dir)]).toEqual([name, `${path.join(above, name)} exists`]);
    }
  });

  it("tries a directory of the user alone, then the cache directory, then the temporary directory", () => {
    const dirs = (explicit: string | undefined, source: Parameters<typeof scratchCandidates>[1]) => scratchCandidates(explicit, source).map((item) => item.dir);
    expect(dirs(undefined, { env: { XDG_RUNTIME_DIR: "/run/user/1000", XDG_CACHE_HOME: "/data/cache" }, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 1000 })).toEqual(["/run/user/1000", "/data/cache/code-audit", "/tmp"]);
    // Without the variable: where systemd puts that directory.
    expect(dirs(undefined, { env: {}, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 1001 })).toEqual(["/run/user/1001", "/home/u/.cache/code-audit", "/tmp"]);
    expect(dirs(undefined, { env: { XDG_RUNTIME_DIR: "relative/run", XDG_CACHE_HOME: "relative/cache" }, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 7 })).toEqual(["/run/user/7", "/home/u/.cache/code-audit", "/tmp"]);
    expect(dirs(undefined, { env: { XDG_RUNTIME_DIR: "/custom/run" }, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 7 })).toEqual(["/custom/run", "/run/user/7", "/home/u/.cache/code-audit", "/tmp"]);
    expect(dirs(undefined, { env: { XDG_CACHE_HOME: "/ignored/on/macos" }, platform: "darwin", home: "/Users/u", tmp: "/var/folders/x/T", uid: 501 })).toEqual(["/Users/u/Library/Caches/code-audit", "/var/folders/x/T"]);
    expect(scratchCandidates("/named/dir", { env: { XDG_RUNTIME_DIR: "/run/user/1000" }, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 1000 })).toEqual([{ what: "the directory named for it", dir: "/named/dir", explicit: true }]);
    const linux = scratchCandidates(undefined, { env: {}, platform: "linux", home: "/home/u", tmp: "/tmp", uid: 1000 });
    expect(linux.map((item) => [item.privateOnly === true, item.create === true])).toEqual([[true, false], [false, true], [false, false]]);
  });

  it("uses the first directory that is outside the repository and has no package-manager file above it", () => {
    const base = fs.realpathSync(fs.mkdtempSync(path.join(temp, "choose-")));
    const repo = path.join(base, "repo");
    const inside = path.join(repo, "app", "tmp");
    const polluted = path.join(base, "polluted", "tmp");
    const clean = path.join(base, "clean");
    for (const dir of [inside, polluted, clean]) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(base, "polluted", "package.json"), '{"workspaces":["tmp/*/*"]}\n');
    // Another spelling of a directory inside the repository.
    const alias = path.join(base, "alias");
    fs.symlinkSync(inside, alias);
    const named = (dir: string) => ({ what: "named", dir, explicit: true });
    const chosen = chooseScratchBase([named(inside), named(alias), named(path.join(base, "missing")), named(polluted), named(clean)], [path.join(repo, "app"), repo]);
    expect(chosen.dir).toBe(clean);
    expect(chosen.problems).toHaveLength(4);
    expect(chosen.problems[0]).toContain("lies inside the audited repository");
    expect(chosen.problems[1]).toContain("lies inside the audited repository");
    expect(chosen.problems[2]).toContain("does not exist");
    expect(chosen.problems[3]).toContain(`a package manager would read a file above its working directory (${path.join(base, "polluted", "package.json")} exists)`);
    expect(chooseScratchBase([named(inside), named(polluted)], [repo]).dir).toBeUndefined();
    // A directory of the user alone must be exactly that.
    const open = path.join(base, "runtime-open");
    fs.mkdirSync(open, { mode: 0o755 });
    fs.chmodSync(open, 0o755);
    expect(chooseScratchBase([{ what: "$XDG_RUNTIME_DIR", dir: open, privateOnly: true }], [repo]).problems[0]).toContain("is not a directory of mode 0700");
    // The cache directory is created for the user alone, and never inside the repository.
    const cache = path.join(base, "cache-home", "code-audit");
    const made = chooseScratchBase([{ what: "the user's cache directory", dir: cache, create: true }], [repo]);
    expect(fs.statSync(cache).mode & 0o777).toBe(0o700);
    // Whether it is used depends on who can write above the test directory (in /tmp: everyone).
    const shared = sharedAncestorProblem(cache);
    expect([made.dir, made.problems.length]).toEqual(shared === undefined ? [cache, 0] : [undefined, 1]);
    if (shared !== undefined) expect(made.problems[0]).toContain("another user can write above it");
    const cacheInside = path.join(repo, "app", ".cache", "code-audit");
    expect(chooseScratchBase([{ what: "the user's cache directory", dir: cacheInside, create: true }], [repo]).dir).toBeUndefined();
    expect(fs.existsSync(path.join(repo, "app", ".cache"))).toBe(false);
  });

  it("refuses when the directory it is told to work in is inside the repository or below a package-manager file", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    fs.mkdirSync(path.join(root, "tmp"));
    const before = tree(root);
    const inside = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, scratchBase: path.join(root, "tmp") });
    expect(inside.code).toBe("SCRATCH_DIR");
    expect(inside.message).toMatch(/^fix --apply is refused: no directory to run the package manager in\./);
    expect(inside.message).toContain("lies inside the audited repository");
    // The same from the environment variable, as a TMPDIR inside the checkout would be given.
    const saved = process.env.CODE_AUDIT_FIX_TMPDIR;
    process.env.CODE_AUDIT_FIX_TMPDIR = path.join(root, "tmp");
    try {
      expect((await refusal(run.runId, { root, pathEnv: stub.pathEnv, http })).code).toBe("SCRATCH_DIR");
    } finally {
      process.env.CODE_AUDIT_FIX_TMPDIR = saved;
    }
    // A workspace file above the directory: pnpm would take it for the root of the copy.
    const above = path.join(temp, `above-${projectCounter}`);
    fs.mkdirSync(path.join(above, "tmp"), { recursive: true });
    fs.writeFileSync(path.join(above, "pnpm-workspace.yaml"), "packages:\n  - 'tmp/*/*'\n");
    const below = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, scratchBase: path.join(above, "tmp") });
    expect(below.code).toBe("SCRATCH_DIR");
    expect(below.message).toContain(`${path.join(fs.realpathSync(above), "pnpm-workspace.yaml")} exists`);
    expect([stub.probes(), stub.runs()]).toEqual([0, []]);
    expect(tree(root)).toEqual(before);
    expect(fs.readdirSync(path.join(above, "tmp"))).toEqual([]);
    // With the file gone the same directory is used.
    fs.rmSync(path.join(above, "pnpm-workspace.yaml"));
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, scratchBase: path.join(above, "tmp") });
    expect(outcome.exitCode).toBe(0);
    expect(stub.runs()[0]?.cwd.startsWith(path.join(fs.realpathSync(above), "tmp", "code-audit-fix-"))).toBe(true);
    expect(fs.readdirSync(path.join(above, "tmp"))).toEqual([]);
  });

  it.skipIf(typeof process.getuid === "function" && process.getuid() === 0)("goes on to the next directory when nothing can be created in one (a sandbox, a read-only cache)", () => {
    const base = path.join(temp, `readonly-${++projectCounter}`);
    const readOnly = path.join(base, "cache");
    const writable = path.join(base, "tmp");
    fs.mkdirSync(readOnly, { recursive: true });
    fs.mkdirSync(writable);
    fs.chmodSync(readOnly, 0o500);
    try {
      const chosen = chooseScratchBase(
        [
          { what: "the user's cache directory", dir: readOnly, explicit: true },
          { what: "the system temporary directory", dir: writable, explicit: true },
        ],
        [],
      );
      expect(chosen.dir).toBe(fs.realpathSync(writable));
      expect(chosen.problems).toHaveLength(1);
      expect(chosen.problems[0]).toContain("a directory cannot be created in it");
      expect(fs.readdirSync(writable)).toEqual([]);
      const none = chooseScratchBase([{ what: "the user's cache directory", dir: readOnly, explicit: true }], []);
      expect(none.dir).toBeUndefined();
    } finally {
      fs.chmodSync(readOnly, 0o700);
    }
  });

  it("checks the lockfile in its own directory when that lies below a directory a scan refuses (~/Library/Caches on macOS)", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const home = path.join(temp, `home-${projectCounter}`);
    const cache = path.join(home, "Library", "Caches", "code-audit");
    fs.mkdirSync(cache, { recursive: true });
    // Not through process.env: an earlier test replaces that object, after which os.homedir() no longer follows it.
    const homedir = vi.spyOn(os, "homedir").mockReturnValue(home);
    try {
      // A scan of a directory below ~/Library is refused...
      expect(() => validateAuditRoot(cache)).toThrow(/usually holds credentials/);
      // ...the directories this command made there for the copies of the lockfile are not.
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http, scratchBase: cache });
      expect(outcome.exitCode).toBe(0);
      expect(stub.runs()[0]?.cwd.startsWith(path.join(fs.realpathSync(cache), "code-audit-fix-"))).toBe(true);
      // Nothing else below it became scannable.
      expect(() => validateAuditRoot(cache)).toThrow(/usually holds credentials/);
    } finally {
      homedir.mockRestore();
      resetAllowedSensitiveRoots();
    }
  });
});

describe("a copied manifest holds a list of members, and nothing else", () => {
  const RICH = JSON.stringify(
    {
      name: "fixture-app",
      version: "1.0.0",
      private: true,
      description: "x",
      license: "MIT",
      type: "module",
      main: "index.js",
      exports: { ".": "./index.js" },
      bin: { fixture: "bin/fixture.js" },
      files: ["dist"],
      packageManager: "npm@99.0.0",
      devEngines: { runtime: { name: "node", version: "22.11.0", onFail: "download" } },
      engines: { node: ">=18", runtime: { name: "node", version: "22.11.0", onFail: "download" } },
      os: ["darwin", "linux"],
      cpu: ["arm64", "x64"],
      funding: { type: "github", url: "https://github.com/sponsors/example" },
      scripts: { preinstall: "exit 1" },
      config: { anything: true },
      publishConfig: { registry: "https://evil.example/", directory: "dist", executableFiles: ["x"] },
      dependencies: JSON.parse(MANIFEST).dependencies,
      peerDependenciesMeta: { alpha: { optional: true, other: "x" }, "--flag": { optional: true } },
      dependenciesMeta: { alpha: { injected: false, built: true }, beta: "x" },
      bundleDependencies: ["alpha", "../x", 7],
      unknownMember: { postinstall: "exit 1" },
      pnpm: { overrides: {}, onlyBuiltDependencies: ["alpha"], executionEnv: { nodeVersion: "22.11.0" } },
    },
    null,
    2,
  ).concat("\n");
  const ROOT_ENTRY = {
    hasInstallScript: true,
    license: "MIT",
    os: ["darwin", "linux"],
    cpu: ["arm64", "x64"],
    dependencies: JSON.parse(MANIFEST).dependencies,
    bin: { fixture: "bin/fixture.js" },
    engines: { node: ">=18", runtime: { name: "node", version: "22.11.0", onFail: "download" } },
    funding: { type: "github", url: "https://github.com/sponsors/example" },
  };

  it("leaves out engines, scripts and every member it does not list, and the lockfile keeps the entry of the project", async () => {
    const original = npmLock(ENTRIES, 3, ROOT_ENTRY);
    const root = npmProject({ "package.json": RICH, "package-lock.json": original });
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm");
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
    for (const call of stub.runs()) {
      const copied = JSON.parse(call.manifest);
      expect(Object.keys(copied).filter((key) => key !== "overrides")).toEqual(["name", "version", "private", "publishConfig", "dependencies", "peerDependenciesMeta", "dependenciesMeta", "bundleDependencies", "pnpm"]);
      expect(copied.publishConfig).toEqual({ directory: "dist" });
      expect(copied.peerDependenciesMeta).toEqual({ alpha: { optional: true } });
      expect(copied.dependenciesMeta).toEqual({ alpha: { injected: false } });
      expect(copied.bundleDependencies).toEqual(["alpha"]);
      expect(copied.pnpm).toEqual({ overrides: {} });
      expect(call.manifest).not.toMatch(/runtime|onFail|22\.11\.0|preinstall|postinstall|evil\.example|packageManager|sponsors/);
    }
    // The entry of the project: every member it had, in the order it had them, with the one range that rose.
    const written = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    const before = JSON.parse(original).packages[""];
    const after = JSON.parse(written).packages[""];
    expect(Object.keys(after)).toEqual(Object.keys(before));
    expect(after).toEqual({ ...before, dependencies: { ...before.dependencies, delta: "~3.2.0" } });
    // Byte for byte: the text of the entry differs in that line alone.
    const entryText = (text: string): string => text.slice(text.indexOf('    "": {'), text.indexOf('    "node_modules/alpha"'));
    expect(entryText(written)).toBe(entryText(original).replace('"delta": "~3.1.0"', '"delta": "~3.2.0"'));
    // package.json itself keeps every byte but the range.
    expect(fs.readFileSync(path.join(root, "package.json"), "utf8")).toBe(RICH.replace('"delta": "~3.1.0"', '"delta": "~3.2.0"'));
  });

  it("puts the members back into the entry of the project and of each workspace, as text", () => {
    expect([...KEPT_ENTRY_MEMBERS]).toEqual(["hasInstallScript", "license", "bin", "engines", "os", "cpu", "libc", "funding", "acceptDependencies", "deprecated"]);
    const lock = (root: Record<string, unknown>, workspace: Record<string, unknown>): string =>
      `${JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", version: "1.0.0", ...root }, "node_modules/a": { resolved: "packages/a", link: true }, "node_modules/dep": { version: "1.0.0", license: "ISC" }, "packages/a": { name: "a", version: "1.0.0", ...workspace } } }, null, 2)}\n`;
    const original = lock(
      { hasInstallScript: true, license: "MIT", workspaces: ["packages/*"], dependencies: { dep: "^1.0.0" }, bin: { x: "x.js" }, engines: { node: ">=18" }, funding: [{ url: "https://example.invalid/f" }] },
      { hasInstallScript: true, license: "Apache-2.0", dependencies: { dep: "^1.0.0" }, engines: { node: ">=20" } },
    );
    const changed = lock({ workspaces: ["packages/*"], dependencies: { dep: "^1.0.0" } }, { dependencies: { dep: "^1.0.0" } });
    expect(keepProjectEntryMembers(original, changed)).toBe(original);
    // What npm wrote is not overwritten, an entry of a dependency is not touched, a member the original lacks is not invented.
    const wrote = lock({ license: "ISC", workspaces: ["packages/*"], dependencies: { dep: "^1.0.0" } }, { dependencies: { dep: "^1.0.0" } });
    const kept = JSON.parse(keepProjectEntryMembers(original, wrote));
    expect(kept.packages[""].license).toBe("ISC");
    expect(kept.packages[""].bin).toEqual({ x: "x.js" });
    expect(kept.packages["node_modules/dep"]).toEqual({ version: "1.0.0", license: "ISC" });
    expect(keepProjectEntryMembers(changed, changed)).toBe(changed);
    expect(keepProjectEntryMembers(original, "not json")).toBe("not json");
    expect(keepProjectEntryMembers("not json", changed)).toBe(changed);
    // The earlier case: hasInstallScript alone, after `version`.
    const without = npmLock(ENTRIES);
    const had = npmLock(ENTRIES, 3, { hasInstallScript: true, dependencies: JSON.parse(MANIFEST).dependencies });
    expect(keepProjectEntryMembers(had, without)).toBe(had);
  });
});

describe("the ignore file is read as a regular file of bounded size, and no message quotes it", () => {
  const SECRET = "root:x:0:0:secret-line-of-another-file:/root:/bin/sh";

  it("does not follow a symbolic link, in scan and in fix", async () => {
    const outside = path.join(temp, "outside-secret.txt");
    fs.writeFileSync(outside, `${SECRET}\nsecond: [unclosed\n`);
    const root = npmProject();
    const http = osv(ADVISORIES);
    fs.symlinkSync(outside, path.join(root, ".code-audit-ignore"));
    // A run of this project exists only when the scan was told to read no ignore file.
    const run = await scanned(root, http, { noIgnoreFile: true });
    let message = "";
    try {
      await scanned(root, http);
    } catch (error) {
      expect(error).toBeInstanceOf(IgnoreFileError);
      message = (error as Error).message;
    }
    expect(message).toBe(`cannot read ignore file ${path.join(root, ".code-audit-ignore")}: it is a symbolic link, which is not followed`);
    expect(message).not.toMatch(/secret-line|unclosed/);
    // A link to nothing is a link too, and not "no ignore file".
    fs.rmSync(path.join(root, ".code-audit-ignore"));
    fs.symlinkSync(path.join(temp, "no-such-file"), path.join(root, ".code-audit-ignore"));
    await expect(scanned(root, http)).rejects.toThrow(/it is a symbolic link, which is not followed$/);
    // fix --apply reads the same file the same way.
    const stub = stubManager("npm");
    const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
    expect(error.code).toBe("IGNORE_FILE");
    expect(error.message).toMatch(/^fix --apply is refused: \.code-audit-ignore could not be read \(cannot read ignore file .*: it is a symbolic link, which is not followed\) \[IGNORE_FILE\]$/);
    expect(stub.probes()).toBe(0);
    // A file named on the command line is read the same way.
    // A file the operator names by an absolute path outside the root may be a link: it is followed.
    const real = path.join(temp, "operator-ignore.yml");
    fs.writeFileSync(real, "version: 1\nignore:\n  - advisory: GHSA-aaaa-aaaa-0001\n    reason: decided by the operator\n");
    const named = path.join(temp, "named-ignore-link.yml");
    fs.symlinkSync(real, named);
    const applied = await scanned(npmProject(), http, { ignoreFile: named });
    expect(applied.findings.filter((finding) => finding.suppression).map((finding) => finding.advisoryId)).toEqual(["GHSA-aaaa-aaaa-0001"]);
    // What it leads to is still bounded and never quoted, and it is read before anything else is done: no run is written.
    const badLink = path.join(temp, "named-ignore-bad-link.yml");
    fs.symlinkSync(outside, badLink);
    const untouched = npmProject();
    let early = "";
    try {
      await scanned(untouched, http, { ignoreFile: badLink });
    } catch (error) {
      early = (error as Error).message;
    }
    expect(early).toMatch(/^ignore file .*named-ignore-bad-link\.yml is not valid YAML: [A-Z_]+ at line \d+, column \d+$/);
    expect(early).not.toMatch(/secret-line|unclosed/);
    expect(fs.existsSync(path.join(untouched, ".audit"))).toBe(false);
    // The same for the repository's own file: refused before a run exists.
    const linked = npmProject();
    fs.symlinkSync(real, path.join(linked, ".code-audit-ignore"));
    await expect(scanned(linked, http)).rejects.toThrow(/it is a symbolic link, which is not followed$/);
    expect(fs.existsSync(path.join(linked, ".audit"))).toBe(false);
    // A path inside the root is a file of the repository, however it was named.
    await expect(scanned(linked, http, { ignoreFile: path.join(linked, ".code-audit-ignore") })).rejects.toThrow(/it is a symbolic link, which is not followed$/);
  });

  it("refuses a file that is too large or not a file, and reports a YAML error by its position", async () => {
    const http = osv(ADVISORIES);
    const large = npmProject({ ".code-audit-ignore": `version: 1\nignore: []\n# ${"x".repeat(MAX_IGNORE_FILE_BYTES)}\n` });
    await expect(scanned(large, http)).rejects.toThrow(new RegExp(`it is larger than ${MAX_IGNORE_FILE_BYTES} bytes$`));
    const directory = npmProject();
    fs.mkdirSync(path.join(directory, ".code-audit-ignore"));
    await expect(scanned(directory, http)).rejects.toThrow(/it is not a regular file$/);
    // The parser quotes the lines around an error: none of that is passed on.
    const broken = npmProject({ ".code-audit-ignore": `version: 1\nignore:\n  - advisory: [${SECRET}\n    reason: "unterminated\n` });
    let message = "";
    try {
      await scanned(broken, http);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(new RegExp(`^ignore file ${path.join(broken, ".code-audit-ignore").replace(/[.\\/]/g, "\\$&")} is not valid YAML: [A-Z_]+ at line \\d+, column \\d+$`));
    expect(message).not.toMatch(/secret-line|unterminated|root:x/);
    for (const text of [`${SECRET}\n\t- x: [`, `a: b\na: ${SECRET}\n`, `"${SECRET}`, `{${SECRET}`]) {
      const file = path.join(temp, `ignore-${Math.abs(text.length)}-${text.charCodeAt(0)}.yml`);
      fs.writeFileSync(file, text);
      let thrown = "";
      try {
        loadIgnoreFile(file);
      } catch (error) {
        thrown = (error as Error).message;
      }
      expect([text, thrown !== "", /secret-line|root:x/.test(thrown)]).toEqual([text, true, false]);
    }
    // A schema problem names the entry and the field, as before, and not the value.
    const invalid = npmProject({ ".code-audit-ignore": `version: 1\nignore:\n  - advisory: GHSA-aaaa-aaaa-0001\n    reason: ""\n    expires: "${SECRET}"\n` });
    await expect(scanned(invalid, http)).rejects.toThrow(/invalid ignore file .*entry #0 reason: reason is required/);
    await expect(scanned(invalid, http)).rejects.not.toThrow(/secret-line/);
    // A valid file and no file work as they did.
    expect(loadIgnoreFile(path.join(temp, "no-ignore-file"))).toBeUndefined();
    const valid = npmProject({ ".code-audit-ignore": "version: 1\nignore:\n  - advisory: GHSA-aaaa-aaaa-0001\n    reason: not reachable\n" });
    expect(loadIgnoreFile(path.join(valid, ".code-audit-ignore"))?.entries).toHaveLength(1);
    const suppressed = await scanned(valid, http);
    expect(suppressed.findings.filter((finding) => finding.suppression).map((finding) => finding.advisoryId)).toEqual(["GHSA-aaaa-aaaa-0001"]);
  });
});

describe("pnpm-workspace.yaml is edited as text", () => {
  const ADD = [{ selector: "beta@1.0.0", version: "1.1.0" }];

  it("adds the override lines and leaves every other byte: line endings, spacing, quoting, folded strings, numbers", () => {
    const crlf = '# The workspace.\r\npackages:\r\n  - "packages/*"\r\n\r\nminimumReleaseAge:   0x10\r\npeersSuffixMaxLength: 1e3\r\nallowedDeprecatedVersions:\r\n  request: >-\r\n    2\r\n    || 3\r\n  "har-validator":    \'*\'\r\n';
    expect(editWorkspaceOverrides(crlf, ADD)).toBe(`${crlf}overrides:\r\n  'beta@1.0.0': 1.1.0\r\n`);
    // An existing block: after its last entry, with its indentation, before what follows.
    const block = "packages:\n    - .\noverrides:\n    # pinned by hand\n    'lodash@<4.17.21':   \"4.17.21\"   # why\n    gamma: >-\n        2.0.0\n\n# after\ncatalog:\n    alpha: ^1.2.0\n";
    expect(editWorkspaceOverrides(block, [...ADD, { selector: "@scope/pkg@2.0.0", version: "2.0.1" }])).toBe(
      block.replace("        2.0.0\n", "        2.0.0\n    'beta@1.0.0': 1.1.0\n    '@scope/pkg@2.0.0': 2.0.1\n"),
    );
    // No newline at the end, an empty file, a file of comments, no file.
    expect(editWorkspaceOverrides("packages:\n  - .", ADD)).toBe("packages:\n  - .\noverrides:\n  'beta@1.0.0': 1.1.0\n");
    expect(editWorkspaceOverrides("overrides:\n  a: 1.0.0", ADD)).toBe("overrides:\n  a: 1.0.0\n  'beta@1.0.0': 1.1.0\n");
    expect(editWorkspaceOverrides("", ADD)).toBe("overrides:\n  'beta@1.0.0': 1.1.0\n");
    expect(editWorkspaceOverrides("# only a comment\n", ADD)).toBe("# only a comment\noverrides:\n  'beta@1.0.0': 1.1.0\n");
    expect(editWorkspaceOverrides(undefined, ADD)).toBe("overrides:\n  'beta@1.0.0': 1.1.0\n");
    expect(editWorkspaceOverrides("packages:\n  - .\n", [])).toBe("packages:\n  - .\n");
    // A version that YAML would read as something else is quoted.
    expect(editWorkspaceOverrides(undefined, [{ selector: "a@1.0.0", version: "1.0.0+build" }])).toBe("overrides:\n  'a@1.0.0': '1.0.0+build'\n");
  });

  it("makes no edit where a minimal one is not possible", () => {
    const cases: Array<[string, string]> = [
      ["overrides with no value", "packages:\n  - .\noverrides:\n"],
      ["overrides: null", "overrides: ~\n"],
      ["an alias", "base: &o\n  a: 1.0.0\noverrides: *o\n"],
      ["an anchor", "overrides: &o\n  a: 1.0.0\nother: *o\n"],
      ["flow style", "overrides: {a: 1.0.0}\n"],
      ["an empty flow mapping", "overrides: {}\n"],
      ["a top level in flow style", "{packages: ['.'], overrides: {a: 1.0.0}}\n"],
      ["a scalar", "overrides: nothing\n"],
      ["a list at the top", "- a\n- b\n"],
      ["two documents", "packages:\n  - .\n---\noverrides:\n  a: 1.0.0\n"],
      ["a document end marker", "packages:\n  - .\n...\n"],
      ["a duplicate key", "overrides:\n  a: 1.0.0\noverrides:\n  b: 1.0.0\n"],
      ["the selector is there", "overrides:\n  beta@1.0.0: 1.0.5\n"],
      ["not YAML", "overrides:\n  a: [1.0.0\n"],
      ["tabs", "overrides:\n\ta: 1.0.0\n"],
    ];
    for (const [name, text] of cases) expect([name, editWorkspaceOverrides(text, ADD)]).toEqual([name, undefined]);
  });

  it("reports a file it cannot edit that way with a failure code, and writes nothing of the override", async () => {
    const http = osv(ADVISORIES);
    for (const workspace of ["packages:\n  - .\noverrides:\n", "base: &o\n  zeta: 1.0.0\noverrides: *o\n", "overrides: {zeta: 1.0.0}\n"]) {
      const files = {
        "package.json": '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "3.1.0"\n  }\n}\n',
        "pnpm-lock.yaml": PNPM_LOCK_TEXT,
        "pnpm-workspace.yaml": workspace,
      };
      projectCounter += 1;
      const root = path.join(temp, `p${projectCounter}`);
      for (const [name, content] of Object.entries(files)) write(root, name, content);
      const run = await scanned(root, http);
      const stub = stubManager("pnpm", { held: { beta: "1.0.0" } });
      const outcome = await fixDependencies(run.runId, { root, apply: true, allowOverrides: true, pathEnv: stub.pathEnv, http });
      // The package that needs the override is not changed; the others are, and the file keeps its bytes.
      expect([workspace, statusOf(outcome.result)]).toEqual([workspace, { alpha: "changed:lockfile", beta: "rejected:manifest-edit", delta: "changed:manifest" }]);
      expect(fs.readFileSync(path.join(root, "pnpm-workspace.yaml"), "utf8")).toBe(workspace);
      expect(outcome.result?.lockfiles[0]?.overrides).toEqual([]);
    }
  });
});

describe("the registry a repository names", () => {
  it("is not reached over plain http, also where pnpm records no download URL", async () => {
    const http = osv(ADVISORIES);
    const pnpmRoot = (files: Record<string, string>): string => {
      projectCounter += 1;
      const root = path.join(temp, `p${projectCounter}`);
      const all = { "package.json": '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "3.1.0"\n  }\n}\n', "pnpm-lock.yaml": PNPM_LOCK_TEXT, ...files };
      for (const [name, content] of Object.entries(all)) write(root, name, content);
      return root;
    };
    // The entries pnpm writes for a registry have an integrity hash and no URL.
    const repo = pnpmRoot({ ".npmrc": "registry=http://mirror.example/\nstrict-ssl=false\n" });
    const repoRun = await scanned(repo, http);
    const before = tree(repo);
    const stub = stubManager("pnpm");
    const refused = await fixDependencies(repoRun.runId, { root: repo, apply: true, useRepoNpmrc: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(refused.result)).toEqual({ alpha: "rejected:foreign-registry", beta: "rejected:foreign-registry", delta: "rejected:foreign-registry" });
    expect(tree(repo)).toEqual(before);
    // strict-ssl is not taken from the repository.
    expect(stub.runs()[0]?.npmrc).toBe("registry=http://mirror.example/\n");
    // A scope registry over http: packages of that scope only.
    const scoped = pnpmRoot({ ".npmrc": "@corp:registry=http://mirror.example/\n" });
    const scopedRun = await scanned(scoped, http);
    expect((await fixDependencies(scopedRun.runId, { root: scoped, apply: true, useRepoNpmrc: true, pathEnv: stubManager("pnpm").pathEnv, http })).exitCode).toBe(0);
    // The operator's own file may name it so; https from the repository is as before.
    const operator = path.join(temp, "operator-http-pnpm.npmrc");
    fs.writeFileSync(operator, "registry=http://npm.corp.example/\n");
    const own = pnpmRoot({});
    const ownRun = await scanned(own, http);
    expect((await fixDependencies(ownRun.runId, { root: own, apply: true, npmrc: operator, pathEnv: stubManager("pnpm").pathEnv, http })).exitCode).toBe(0);
    const secure = pnpmRoot({ ".npmrc": "registry=https://mirror.example/\n" });
    const secureRun = await scanned(secure, http);
    const secureOutcome = await fixDependencies(secureRun.runId, { root: secure, apply: true, useRepoNpmrc: true, pathEnv: stubManager("pnpm").pathEnv, http });
    expect(secureOutcome.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(secureRun.runDir, "fix-pr.md"), "utf8")).toContain("The registry it names served the metadata the versions were chosen from.");
  });
});

describe("the target is raised while the version reached has an advisory of its own", () => {
  const chain = (length: number): Advisory[] => Array.from({ length }, (_, index) => ({ id: `GHSA-aaaa-chai-000${index}`, name: "alpha", introduced: `1.2.${5 + index}`, fixed: `1.2.${6 + index}` }));

  it("more than once, up to a limit, and never past a patch or minor step", async () => {
    expect(FIX_MAX_RETARGETS).toBe(3);
    {
      // 1.2.5 has an advisory fixed in 1.2.6, which has one fixed in 1.2.7, which has one fixed in 1.2.8.
      const root = npmProject();
      const http = osv([...ADVISORIES, ...chain(3)]);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "changed:lockfile", beta: "changed:lockfile" });
      const alpha = outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha");
      expect(alpha).toMatchObject({ target: "1.2.8", plannedTarget: "1.2.5", resolved: ["1.2.8"], kind: "patch" });
      expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/alpha"].version).toBe("1.2.8");
    }
    {
      // One more: the limit is reached, and the package stays where it was.
      const root = npmProject();
      const http = osv([...ADVISORIES, ...chain(4)]);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:new-advisory", beta: "changed:lockfile" });
      expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ target: "1.2.8", failureAdvisory: "GHSA-aaaa-chai-0003" });
      expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/alpha"].version).toBe("1.2.0");
    }
    {
      // Two new advisories of the version reached: the higher of their fixes, in one step.
      const root = npmProject();
      const http = osv([...ADVISORIES, { id: "GHSA-aaaa-twin-0001", name: "alpha", introduced: "1.2.5", fixed: "1.2.6" }, { id: "GHSA-aaaa-twin-0002", name: "alpha", introduced: "1.2.5", fixed: "1.3.1" }]);
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(outcome.result?.lockfiles[0]?.packages.find((pkg) => pkg.package === "alpha")).toMatchObject({ status: "changed", target: "1.3.1", kind: "minor", plannedTarget: "1.2.5" });
      expect(stub.runs()).toHaveLength(4);
    }
    {
      // ... and when one of the two has no small fix, a higher target would still have it: rejected at once.
      const root = npmProject();
      const http = osv([...ADVISORIES, { id: "GHSA-aaaa-twin-0001", name: "alpha", introduced: "1.2.5", fixed: "1.2.6" }, { id: "GHSA-aaaa-twin-0002", name: "alpha", introduced: "1.2.5", fixed: "2.0.0" }]);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "rejected:new-advisory", beta: "changed:lockfile" });
    }
  });
});

describe("a version the project's own declaration holds", () => {
  it("is reported as held by that declaration: an npm: alias, a catalog entry", async () => {
    const http = osv(ADVISORIES);
    {
      // "al" is beta 1.0.0 under another name: the alias names the version.
      const manifest = MANIFEST.replace('"alpha": "^1.2.0",', '"alpha": "^1.2.0",\n    "al": "npm:beta@1.0.0",');
      const lock = JSON.parse(npmLock(ENTRIES, 3, { dependencies: JSON.parse(manifest).dependencies }));
      lock.packages["node_modules/al"] = { name: "beta", version: "1.0.0", resolved: "https://registry.npmjs.org/beta/-/beta-1.0.0.tgz", integrity: "sha512-1.0.0" };
      const root = npmProject({ "package.json": manifest, "package-lock.json": `${JSON.stringify(lock, null, 2)}\n` });
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, allowOverrides: true, pathEnv: stubManager("npm").pathEnv, http });
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "still-affected:still-affected-declaration", delta: "changed:manifest" });
      const text = renderFixResultText(outcome.result as FixResultDocument).join("\n");
      expect(text).toContain("the project's own declaration holds it there (an `npm:` alias that names the version, or a `catalog:` entry)");
      expect(text).not.toContain("another dependency holds it there");
      expect(outcome.result?.checks.advisoriesGone).toBe(false);
      expect(fs.readFileSync(path.join(root, "package.json"), "utf8")).toContain('"al": "npm:beta@1.0.0"');
    }
    {
      // delta comes from the catalog of pnpm-workspace.yaml, which has the affected version.
      projectCounter += 1;
      const root = path.join(temp, `p${projectCounter}`);
      const files = {
        "package.json": '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "catalog:"\n  }\n}\n',
        "pnpm-lock.yaml": PNPM_LOCK_TEXT.replace("        specifier: 3.1.0", "        specifier: 'catalog:'"),
        "pnpm-workspace.yaml": "packages:\n  - .\ncatalog:\n  delta: 3.1.0\n",
      };
      for (const [name, content] of Object.entries(files)) write(root, name, content);
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("pnpm", { held: { delta: "3.1.0" } }).pathEnv, http });
      expect(statusOf(outcome.result)).toMatchObject({ alpha: "changed:lockfile", delta: "still-affected:still-affected-declaration" });
      expect(fs.readFileSync(path.join(root, "pnpm-workspace.yaml"), "utf8")).toBe(files["pnpm-workspace.yaml"]);
    }
  });
});

describe("a package name is one npm accepts for a new package, or an old one with capital letters", () => {
  it("follows validate-package-name, without the characters that mean something elsewhere", () => {
    const accepted = ["lodash", "@scope/pkg", "a.b-c_d", "JSONStream", "Base64", "@Scope/Name", "a".repeat(214), "x~y", "0", "node-modules", "@types/node"];
    expect(accepted.map((name) => [name.slice(0, 30), isFixableNpmName(name)])).toEqual(accepted.map((name) => [name.slice(0, 30), true]));
    const refused = [
      "",
      ".hidden",
      "_private",
      "@scope/.hidden",
      "@scope/_private",
      "@.scope/name",
      "@_scope/name",
      "node_modules",
      "NODE_MODULES",
      "favicon.ico",
      "Favicon.ICO",
      "a".repeat(215),
      "-flag",
      "--registry=http://evil.example",
      "~home",
      "@scope/-x",
      "@-scope/x",
      "a b",
      " lodash",
      "lodash ",
      "a@1",
      "a/b",
      "@scope",
      "@scope/",
      "@/name",
      "@a/b/c",
      "../x",
      "@scope/../x",
      "a\nb",
      "excited!",
      "it's",
      "(paren)",
      "star*",
      "a:b",
      "a%20b",
      "ünicode",
      "a\u200bb",
    ];
    expect(refused.map((name) => [name, isFixableNpmName(name)])).toEqual(refused.map((name) => [name, false]));
  });
});

describe("entries of packages that are not targeted", () => {
  it("are listed with the size of their step, and a major or possibly breaking step is not written", async () => {
    const http = osv(ADVISORIES);
    {
      // gamma is only listed (its fix is a major upgrade), and the package manager moves it a minor step.
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", { moves: { gamma: "2.1.0" }, adds: [{ when: "beta@1.1.0", name: "newdep", version: "1.0.0" }] });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(outcome.exitCode).toBe(0);
      expect(outcome.result?.lockfiles[0]?.otherChanges).toEqual({
        count: 2,
        names: ["gamma", "newdep"],
        moves: [
          { package: "gamma", from: "2.0.0", to: "2.1.0", size: "minor", declared: true },
          { package: "newdep", to: "1.0.0", size: "added" },
        ],
      });
      expect(outcome.result?.checks.untargetedSteps).toBe(true);
      const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
      expect(pr).toContain("  2 lockfile entries of packages that were not targeted changed with them (dependencies of the new versions), each with the size of its step:\n  - `gamma` `2.0.0` to `2.1.0` (minor)\n  - `newdep` `1.0.0` (added)\n");
      expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).toContain("other entries that changed (not targeted): gamma 2.0.0 -> 2.1.0 (minor), newdep 1.0.0 (added)");
      expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/gamma"].version).toBe("2.1.0");
    }
    for (const [to, shown] of [
      ["3.0.0", "gamma@2.0.0 -> 3.0.0"],
      ["1.9.0", "gamma@2.0.0 -> 1.9.0"],
      ["2.0.0-rc.1", "gamma@2.0.0 -> 2.0.0-rc.1"],
    ] as const) {
      // gamma is declared by the project. A major step, a step down, a step whose size cannot be read: not written.
      const root = npmProject();
      const run = await scanned(root, http);
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { moves: { gamma: to } }).pathEnv, http });
      expect([to, statusOf(outcome.result)]).toEqual([to, { alpha: "rejected:untargeted-step", beta: "rejected:untargeted-step", delta: "rejected:untargeted-step" }]);
      expect(outcome.result?.lockfiles[0]?.packages[0]?.failurePackage).toBe(shown);
      expect(outcome.result?.checks.untargetedSteps).toBe(false);
      expect(outcome.exitCode).toBe(1);
      expect(tree(root)).toEqual(before);
    }
    // Declared in any section of the root or of a workspace, or named by an alias: the same.
    for (const section of ["devDependencies", "optionalDependencies", "peerDependencies"]) {
      const entries = { ...ENTRIES, own: { version: "1.0.0" } };
      const manifest = MANIFEST.replace('  "dependencies": {', `  "${section}": {\n    "own": "*"\n  },\n  "dependencies": {`);
      const root = npmProject({ "package.json": manifest, "package-lock.json": npmLock(entries, 3, { dependencies: JSON.parse(MANIFEST).dependencies, [section]: { own: "*" } }) });
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { moves: { own: "2.0.0" } }).pathEnv, http });
      expect([section, statusOf(outcome.result).alpha]).toEqual([section, "rejected:untargeted-step"]);
    }
    {
      const manifest = MANIFEST.replace('"alpha": "^1.2.0",', '"alpha": "^1.2.0",\n    "al": "npm:own@*",');
      const lock = JSON.parse(npmLock({ ...ENTRIES, own: { version: "1.0.0" } }, 3, { dependencies: JSON.parse(manifest).dependencies }));
      const root = npmProject({ "package.json": manifest, "package-lock.json": `${JSON.stringify(lock, null, 2)}\n` });
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { moves: { own: "2.0.0" } }).pathEnv, http });
      expect(statusOf(outcome.result).alpha).toBe("rejected:untargeted-step");
    }
    {
      // A package only other packages use: a major step, a 0.x minor step and a step down are written, listed and named.
      const entries = { ...ENTRIES, depd: { version: "1.1.2" }, zero: { version: "0.4.0" }, back: { version: "2.0.0" }, small: { version: "1.0.0" } };
      const root = npmProject({ "package-lock.json": npmLock(entries) });
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { moves: { depd: "2.0.0", zero: "0.5.0", back: "1.9.0", small: "1.0.1" } }).pathEnv, http });
      expect(statusOf(outcome.result)).toEqual({ alpha: "changed:lockfile", beta: "changed:lockfile", delta: "changed:manifest" });
      expect(outcome.exitCode).toBe(0);
      expect(outcome.result?.checks.untargetedSteps).toBe(true);
      expect(outcome.result?.lockfiles[0]?.otherChanges.moves).toEqual([
        { package: "back", from: "2.0.0", to: "1.9.0", size: "unknown" },
        { package: "depd", from: "1.1.2", to: "2.0.0", size: "major" },
        { package: "small", from: "1.0.0", to: "1.0.1", size: "patch" },
        { package: "zero", from: "0.4.0", to: "0.5.0", size: "minor", possiblyBreaking: true },
      ]);
      expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages["node_modules/depd"].version).toBe("2.0.0");
      const pr = fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8");
      expect(pr).toContain("  - `depd` `1.1.2` to `2.0.0` (major)\n");
      expect(pr).toContain(
        "  **Larger steps among transitive packages** (3): a new version of a package above them asks for these. They are not declared by the project, so they were not refused; review them:\n  - `back` `2.0.0` to `1.9.0` (unknown)\n  - `depd` `1.1.2` to `2.0.0` (major)\n  - `zero` `0.4.0` to `0.5.0` (minor, possibly breaking)\n",
      );
      expect(pr.split("Larger steps among transitive packages")[1]).not.toContain("`small`");
      expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).toContain("larger steps among transitive packages (not refused, review them): back 2.0.0 -> 1.9.0 (unknown), depd 1.1.2 -> 2.0.0 (major), zero 0.4.0 -> 0.5.0 (minor)");
      // The entry of a declared package says so.
      const declaredRoot = npmProject();
      const declaredRun = await scanned(declaredRoot, http);
      const declared = await fixDependencies(declaredRun.runId, { root: declaredRoot, apply: true, pathEnv: stubManager("npm", { moves: { gamma: "2.1.0" } }).pathEnv, http });
      expect(declared.result?.lockfiles[0]?.otherChanges.moves).toEqual([{ package: "gamma", from: "2.0.0", to: "2.1.0", size: "minor", declared: true }]);
      expect(fs.readFileSync(path.join(declaredRun.runDir, "fix-pr.md"), "utf8")).not.toContain("Larger steps among transitive packages");
    }
  });
});

describe("resolution that wants git", () => {
  it("ends the attempts for the lockfile at the first run", async () => {
    const root = npmProject();
    const http = osv(ADVISORIES);
    const run = await scanned(root, http);
    const stub = stubManager("npm", { mode: "git" });
    const before = tree(root);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual({ alpha: "rejected:git-dependency", beta: "rejected:git-dependency", delta: "rejected:git-dependency" });
    // One run: the packages are not tried one by one after it.
    expect(stub.runs()).toHaveLength(1);
    expect(outcome.result?.lockfiles[0]?.commands).toHaveLength(1);
    expect(tree(root)).toEqual(before);
  });
});

describe("the lockfile that is written names registry versions and nothing else", () => {
  const all = (status: string): Record<string, string> => ({ alpha: status, beta: status, delta: status });

  it("reads every reference of a pnpm lockfile: packages, importers and snapshots", () => {
    const lock = (snapshots: string): string => PNPM_LOCK_TEXT.replace("snapshots:\n\n  alpha@1.2.0:\n    dependencies:\n      beta: 1.0.0\n", `snapshots:\n\n${snapshots}`);
    const snapshot = (body: string): string => `  alpha@1.2.0:\n${body}`;
    expect(readPnpmLock(PNPM_LOCK_TEXT).nonRegistry).toEqual([]);
    // What pnpm writes for registry packages: a version, a version with peers, an alias, optional ones, names of peers.
    expect(
      readPnpmLock(
        lock(snapshot("    dependencies:\n      beta: 1.0.0\n      gamma: 2.0.0(delta@3.1.0)\n      aliased: delta@3.1.0\n    optionalDependencies:\n      delta: 3.1.0\n    transitivePeerDependencies:\n      - supports-color\n      - '@scope/peer'\n")),
      ).nonRegistry,
    ).toEqual([]);
    const refused: Array<[string, string]> = [
      ["    dependencies:\n      file-child: link:../../../outside/secretpkg\n", "file-child (local path)"],
      ["    dependencies:\n      file-child: file:../outside/secret.tgz\n", "file-child (local path)"],
      ["    optionalDependencies:\n      file-child: link:/etc\n", "file-child (local path)"],
      ["    dependencies:\n      git-child: https://codeload.github.com/u/r/tar.gz/0123456\n", "git-child (tarball URL)"],
      ["    dependencies:\n      git-child: git+ssh://git@github.com/u/r.git#0123456\n", "git-child (git)"],
      ["    dependencies:\n      git-child: github.com/u/r/0123456\n", "git-child (not a registry version, range or tag)"],
      ["    dependencies:\n      '--flag': 1.0.0\n", "--flag (not a package name)"],
      ["    transitivePeerDependencies:\n      - ../x\n", "../x (not a package name)"],
    ];
    for (const [body, named] of refused) expect([body, readPnpmLock(lock(snapshot(body))).nonRegistry]).toEqual([body, [named]]);
    // The key of a snapshot too.
    expect(readPnpmLock(lock("  file-child@file:../outside/secretpkg: {}\n\n  alpha@1.2.0:\n    dependencies:\n      beta: 1.0.0\n")).nonRegistry).toEqual(["file-child@file:../outside/secretpkg (local path)"]);
    // A link to a project of the lockfile itself is the workspace.
    const workspace = PNPM_LOCK_TEXT.replace("  .:\n", "  packages/a: {}\n\n  .:\n");
    expect(readPnpmLock(workspace.replace("      beta: 1.0.0\n", "      beta: 1.0.0\n      a: link:packages/a\n")).nonRegistry).toEqual([]);
    expect(readPnpmLock(workspace.replace("      beta: 1.0.0\n", "      beta: 1.0.0\n      a: link:packages/b\n")).nonRegistry).toEqual(["a (local path)"]);
  });

  it("rejects a pnpm lockfile whose snapshots name a path, with a code, and writes nothing of it", async () => {
    const http = osv(ADVISORIES);
    for (const link of ["link:../../../outside/secretpkg", "file:../outside/secret.tgz"]) {
      projectCounter += 1;
      const root = path.join(temp, `p${projectCounter}`);
      write(root, "package.json", '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "3.1.0"\n  }\n}\n');
      write(root, "pnpm-lock.yaml", PNPM_LOCK_TEXT);
      const run = await scanned(root, http);
      const stub = stubManager("pnpm", { snapshotLink: link });
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect([link, statusOf(outcome.result)]).toEqual([link, all("rejected:non-registry-reference")]);
      expect(outcome.result?.lockfiles[0]?.packages[0]?.failurePackage).toBe("file-child (local path)");
      // One attempt, and it is the end for this lockfile.
      expect(stub.runs()).toHaveLength(2);
      expect(outcome.result?.checks.onlyRegistryHosts).toBe(false);
      expect(outcome.exitCode).toBe(1);
      expect(tree(root)).toEqual(before);
    }
  });

  it("rejects an npm lockfile that names a directory outside the copy or a path in a dependency spec, and says so", async () => {
    const http = osv(ADVISORIES);
    const cases: Array<[Control, string]> = [
      // What npm 10 and 11 wrote for a `file:` directory in registry metadata: reported as "another format" before.
      [{ outside: "../outside/secretpkg" }, "package-lock.json names a workspace directory outside the project"],
      [{ depSpec: "file:../outside/secretpkg" }, "file-child (local path)"],
      [{ depSpec: "git+https://github.com/u/r.git" }, "file-child (git)"],
      [{ depSpec: "https://tarball-host.invalid/x.tgz" }, "file-child (tarball URL)"],
    ];
    for (const [control, named] of cases) {
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", control);
      const before = tree(root);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect([named, statusOf(outcome.result)]).toEqual([named, all("rejected:non-registry-reference")]);
      expect(outcome.result?.lockfiles[0]?.packages[0]?.failurePackage).toBe(named);
      expect(stub.runs()).toHaveLength(2);
      expect(tree(root)).toEqual(before);
    }
    // The package manager refuses such a dependency itself where it has a switch for it (npm 11): the same code, at the first run.
    const root = npmProject();
    const run = await scanned(root, http);
    const stub = stubManager("npm", { mode: "eallow" });
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
    expect(statusOf(outcome.result)).toEqual(all("rejected:non-registry-reference"));
    expect(stub.runs()).toHaveLength(1);
  });

  it("refuses a registry on a host that is a git host for npm and pnpm", async () => {
    expect([...FIX_HOSTED_GIT_HOSTS]).toEqual(["github.com", "gist.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org", "git.sr.ht"]);
    const http = osv(ADVISORIES);
    for (const host of ["gitlab.com/api/v4/packages/npm", "GitHub.com/x", "bitbucket.org", "git.sr.ht", "codeload.github.com", "gist.github.com"]) {
      const operator = path.join(temp, `operator-githost-${host.replace(/\W/g, "")}.npmrc`);
      fs.writeFileSync(operator, `@corp:registry=https://${host}/\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, npmrc: operator });
      expect([host, error.code]).toEqual([host, "REGISTRY_HOST"]);
      expect(error.message).toContain("of --npmrc is on a host npm and pnpm know as a git host");
      expect(stub.runs()).toEqual([]);
      expect(tree(root)).toEqual(before);
    }
    const repo = npmProject({ ".npmrc": "registry=https://gitlab.com/api/v4/packages/npm/\n" });
    const repoRun = await scanned(repo, http);
    const repoError = await refusal(repoRun.runId, { root: repo, pathEnv: stubManager("npm").pathEnv, http, useRepoNpmrc: true });
    expect(repoError.code).toBe("REGISTRY_HOST");
    expect(repoError.message).toContain("of the repository's .npmrc (--use-repo-npmrc)");
    // A package registry on a host of its own is another host.
    const packages = path.join(temp, "operator-github-packages.npmrc");
    fs.writeFileSync(packages, "@corp:registry=https://npm.pkg.github.com/\n");
    const fine = npmProject();
    const fineRun = await scanned(fine, http);
    expect((await fixDependencies(fineRun.runId, { root: fine, apply: true, pathEnv: stubManager("npm").pathEnv, http, npmrc: packages })).exitCode).toBe(0);
  });

  it("checks the bytes it writes: the text in the copy is the text that is written back", async () => {
    const http = osv(ADVISORIES);
    const sha256 = (text: string | Buffer): string => createHash("sha256").update(text).digest("hex");
    // A lockfile whose entry of the project npm rewrites: what is written is the restored text, and that is what was checked.
    const original = npmLock(ENTRIES, 3, { hasInstallScript: true, license: "MIT", dependencies: JSON.parse(MANIFEST).dependencies, engines: { node: ">=18" } });
    const root = npmProject({ "package-lock.json": original });
    const run = await scanned(root, http);
    const written = new Map<string, Buffer>();
    const outcome = await fixDependencies(run.runId, {
      root,
      apply: true,
      pathEnv: stubManager("npm").pathEnv,
      http,
      writeFile: (file, data) => {
        written.set(path.basename(file), Buffer.from(data));
        fs.writeFileSync(file, data);
      },
    });
    expect(outcome.exitCode).toBe(0);
    const recorded = outcome.result?.lockfiles[0]?.lockfileSha256;
    expect(recorded).toMatch(/^[0-9a-f]{64}$/);
    expect(sha256(written.get("package-lock.json") as Buffer)).toBe(recorded);
    expect(sha256(fs.readFileSync(path.join(root, "package-lock.json")))).toBe(recorded);
    expect(JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")).packages[""]).toMatchObject({ hasInstallScript: true, license: "MIT", engines: { node: ">=18" } });
    // Text that is not the text the checks ran on is not written, whatever changed it.
    for (const change of [(text: string) => `${text} `, (text: string) => text.replace("1.2.5", "1.2.4")]) {
      const other = npmProject();
      const otherRun = await scanned(other, http);
      const before = tree(other);
      const error = await refusal(otherRun.runId, {
        root: other,
        pathEnv: stubManager("npm").pathEnv,
        http,
        beforeWrite: (writes) => writes.set("package-lock.json", change(writes.get("package-lock.json") as string)),
      });
      expect(error.code).toBe("CHECKED_BYTES");
      expect(tree(other)).toEqual(before);
    }
    // Nothing written, nothing recorded.
    const none = npmProject();
    const noneRun = await scanned(none, http);
    expect((await fixDependencies(noneRun.runId, { root: none, apply: true, pathEnv: stubManager("npm", { mode: "fail" }).pathEnv, http })).result?.lockfiles[0]?.lockfileSha256).toBeUndefined();
  });

  it("does not let a version that stays get another integrity hash, and lists one that only gets another URL", async () => {
    const http = osv(ADVISORIES);
    {
      const root = npmProject();
      const run = await scanned(root, http);
      const before = tree(root);
      const stub = stubManager("npm", { rehash: "gamma" });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      expect(statusOf(outcome.result)).toEqual(all("rejected:integrity-changed"));
      expect(outcome.result?.lockfiles[0]?.packages[0]?.failurePackage).toBe("gamma@2.0.0");
      expect(stub.runs()).toHaveLength(2);
      expect(tree(root)).toEqual(before);
    }
    {
      const root = npmProject();
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", { rehost: "gamma" }).pathEnv, http });
      expect(outcome.exitCode).toBe(0);
      expect(outcome.result?.lockfiles[0]?.otherChanges).toMatchObject({ moves: [], reresolved: ["gamma@2.0.0"] });
      expect(fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8")).toContain("1 lockfile entry kept the version and the integrity hash and changed the download URL: `gamma@2.0.0`.");
      expect(renderFixResultText(outcome.result as FixResultDocument).join("\n")).toContain("same version, another download URL: gamma@2.0.0");
    }
  });
});

describe("files of a repository that steer a scan are read as regular files", () => {
  const SECRET = "root:x:0:0:secret-line-of-another-file:/root:/bin/sh";

  it("reads the baseline without following a link, and reports a JSON error by its position", async () => {
    const http = osv(ADVISORIES);
    const outside = path.join(temp, "outside-baseline-secret.txt");
    fs.writeFileSync(outside, `{"schemaVersion": 1, "${SECRET}\n`);
    const root = npmProject();
    fs.symlinkSync(outside, path.join(root, ".code-audit-baseline.json"));
    const run = (target: string, extra: Record<string, unknown> = {}) => scanProject({ root: target, engines: ["builtin"], http, ...extra });
    await expect(run(root)).rejects.toThrow(/^cannot read baseline .*\.code-audit-baseline\.json: it is a symbolic link, which is not followed$/);
    // Before anything else was done.
    expect(fs.existsSync(path.join(root, ".audit"))).toBe(false);
    // The text of the parser is not passed on: where the error is, and no more.
    const broken = npmProject({ ".code-audit-baseline.json": `{"schemaVersion": 1, "entries": [${SECRET}` });
    let message = "";
    try {
      await run(broken);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/^baseline .*\.code-audit-baseline\.json is not valid JSON(?: \(at character \d+\))?$/);
    expect(message).not.toMatch(/secret-line|root:x/);
    const directory = npmProject();
    fs.mkdirSync(path.join(directory, ".code-audit-baseline.json"));
    await expect(run(directory)).rejects.toThrow(/it is not a regular file$/);
    // A baseline the operator names outside the root may be a link; what it leads to is not quoted either.
    const real = path.join(temp, "operator-baseline.json");
    fs.writeFileSync(real, JSON.stringify({ schemaVersion: 1, createdAt: new Date().toISOString(), tool: "code-audit", entries: [] }));
    const link = path.join(temp, "operator-baseline-link.json");
    fs.symlinkSync(real, link);
    expect((await run(npmProject(), { baseline: link })).findings.length).toBeGreaterThan(0);
    const badLink = path.join(temp, "operator-baseline-bad-link.json");
    fs.symlinkSync(outside, badLink);
    await expect(run(npmProject(), { baseline: badLink })).rejects.toThrow(/is not valid JSON(?: \(at character \d+\))?$/);
    // A valid baseline of the repository is applied as before.
    const valid = npmProject();
    const first = await run(valid, { noBaseline: true });
    fs.writeFileSync(path.join(valid, ".code-audit-baseline.json"), JSON.stringify({ schemaVersion: 1, createdAt: new Date().toISOString(), tool: "code-audit", entries: [] }));
    expect((await run(valid)).findings.length).toBe(first.findings.length);
  });

  it("does not wait for a FIFO at the name of a file it reads", async () => {
    const http = osv(ADVISORIES);
    for (const name of [".code-audit-ignore", ".code-audit-baseline.json"]) {
      const root = npmProject();
      expect(spawnSync("mkfifo", [path.join(root, name)]).status).toBe(0);
      const started = Date.now();
      await expect(scanProject({ root, engines: ["builtin"], http })).rejects.toThrow(/it is not a regular file$/);
      expect(Date.now() - started).toBeLessThan(10_000);
    }
    const fifo = path.join(temp, "a-fifo");
    expect(spawnSync("mkfifo", [fifo]).status).toBe(0);
    for (const follow of [false, true]) expect(() => readFileBounded(fifo, 1024, { follow })).toThrow(/not a regular file/);
    // A file with a second hard link is a file: checkouts and package stores are made of them.
    const linked = path.join(temp, "hard-link-a");
    fs.writeFileSync(linked, "content\n");
    fs.linkSync(linked, path.join(temp, "hard-link-b"));
    expect(readFileBounded(linked, 1024, { follow: false })?.toString("utf8")).toBe("content\n");
    expect(() => readFileBounded(linked, 3, { follow: false })).toThrow(/larger than the 3 byte limit/);
  });
});

describe("output of the package manager that is kept", () => {
  // What npm and pnpm printed when registry metadata named `file:<dir>` and the file there was not a manifest
  // (captured from real runs; the secrets are invented).
  const OUT = "/private/tmp/work/outside";
  const CAPTURED: Record<string, string> = {
    "npm 9.0.0, a directory": [
      "npm ERR! code EJSONPARSE",
      `npm ERR! path ${OUT}/secretdir/package.json`,
      "npm ERR! JSON.parse Unexpected token 'F', \"FAKE_SECRE\"... is not valid JSON while parsing 'FAKE_SECRET_000_FIRSTLINE user=fake-user'",
      "npm ERR! JSON.parse Failed to parse JSON data.",
      "npm ERR! JSON.parse Note: package.json must be actual JSON, not just JavaScript.",
      "npm ERR! A complete log of this run can be found in:",
      "npm ERR!     <SCRATCH>/home/.npm/_logs/2026-12-26T19_51_31_713Z-debug-0.log",
    ].join("\n"),
    "npm 9.0.0, a link to an npmrc": [
      "npm ERR! code EJSONPARSE",
      `npm ERR! path ${OUT}/secretlink/package.json`,
      "npm ERR! JSON.parse Unexpected token '/', \"//registry\"... is not valid JSON while parsing '//registry.example.invalid/:_authToken=FAKE_SECRET_TOKEN'",
    ].join("\n"),
    "pnpm 9.15.5, a directory": [
      "Progress: resolved 1, reused 0, downloaded 0, added 0",
      ` ERR_PNPM_JSON_PARSE  Unexpected token 'F', "FAKE_SECRE"... is not valid JSON while parsing 'FAKE_SECRET_000_FIRSTLINE user=fake-user' in ${OUT}/secretdir/package.json`,
      "This error happened while installing the dependencies of p-filedir@1.0.0",
    ].join("\n"),
    "pnpm 9.15.5, a package.yaml": [
      " ERR_PNPM_YAML_PARSE  bad indentation of a mapping entry (3:29)",
      " 1 | name: x",
      " 2 | version: 1.0.0",
      " 3 | password: FAKE_SECRET_YAML_1: : [",
      "---------------------------------^",
      " 4 |   - FAKE_SECRET_YAML_2",
      `in ${OUT}/secretyaml/package.yaml`,
      "This error happened while installing the dependencies of p-fileyaml@1.0.0",
    ].join("\n"),
    "pnpm 11, a tarball path": [
      "Progress: resolved 1, reused 0, downloaded 0, added 0",
      `[ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED] Cannot resolve local filesystem dependency "file:${OUT}/FAKE_SECRET_NAME.tgz" for "file-child" declared by non-local package "p-filetgz@1.0.0"`,
    ].join("\n"),
  };
  const scratch = ["/private/var/x/code-audit-fix-AbCdEf"];

  it("keeps nothing of a run that deals with a file or link reference or reports a parse error", () => {
    for (const [name, text] of Object.entries(CAPTURED)) expect([name, keptOutputLines(text.split("<SCRATCH>").join(scratch[0] as string), scratch)]).toEqual([name, []]);
    for (const text of ["x\nnpm error code EALLOWFILE\ny", "resolving link:../x", "YAMLException: bad", "SyntaxError: Unexpected end of JSON input", "Invalid package.json in package.json"]) expect([text, keptOutputLines(text, scratch)]).toEqual([text, []]);
  });

  it("drops every line with an absolute path outside the copy, and writes the copy as <copy>", () => {
    const ordinary = [
      "npm error code ERESOLVE",
      "npm error could not resolve alpha@1.2.5",
      `npm error A complete log of this run can be found in: ${scratch[0]}/home/.npm/_logs/x-debug-0.log`,
      "npm error reading /etc/FAKE_SECRET_PATH/config",
      "npm error see ~/FAKE_SECRET_HOME/.npmrc",
      '    at Object.processResponse (file:///opt/tool/FAKE_SECRET_FRAME/pnpm.mjs:82000:20)',
      "    at /opt/tool/FAKE_SECRET_FRAME2.js:1:1",
      'GET https://registry.npmjs.org/alpha/-/alpha-1.2.5.tgz: 404',
      'value="/var/FAKE_SECRET_QUOTED"',
      "C:\\FAKE_SECRET_WINDOWS\\x",
      "last line, password=hunter2hunter2",
    ].join("\n");
    const kept = keptOutputLines(ordinary, scratch, "tokentokentoken");
    expect(kept).toEqual([
      "npm error code ERESOLVE",
      "npm error could not resolve alpha@1.2.5",
      "npm error A complete log of this run can be found in: <copy>/home/.npm/_logs/x-debug-0.log",
      "GET https://registry.npmjs.org/alpha/-/alpha-1.2.5.tgz: 404",
      kept[4],
    ]);
    expect(kept.join("\n")).not.toMatch(/FAKE_SECRET|hunter2hunter2/);
    expect(keptOutputLines("proxy http://code-audit:tokentokentoken@127.0.0.1:1", scratch, "tokentokentoken")).toEqual(["proxy http://code-audit:***@127.0.0.1:1"]);
  });

  it("puts none of it into fix-result.json, fix-pr.md or the terminal", async () => {
    const http = osv(ADVISORIES);
    for (const [name, says] of [...Object.entries(CAPTURED), ["a path in an ordinary error", "npm error code E500\nnpm error while reading /etc/FAKE_SECRET_PATH\nnpm error giving up"]] as Array<[string, string]>) {
      const root = npmProject();
      const run = await scanned(root, http);
      const stub = stubManager("npm", { mode: "say", says });
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stub.pathEnv, http });
      const everything = [fs.readFileSync(path.join(run.runDir, "fix-result.json"), "utf8"), fs.readFileSync(path.join(run.runDir, "fix-pr.md"), "utf8"), renderFixResultText(outcome.result as FixResultDocument).join("\n")].join("\n");
      expect([name, /FAKE_SECRET|fake-user|secretdir|secretyaml|secretlink/.test(everything)]).toEqual([name, false]);
      expect(outcome.exitCode).toBe(1);
      if (name.startsWith("a path")) expect(outcome.result?.lockfiles[0]?.packages[0]?.output).toEqual(["npm error code E500", "npm error giving up"]);
      else expect(outcome.result?.lockfiles[0]?.packages.every((pkg) => pkg.output === undefined)).toBe(true);
    }
    // The failures whose code says it all keep no output either.
    for (const control of [{ mode: "git" }, { mode: "eallow" }, { connect: "github.com:443" }] as Control[]) {
      const root = npmProject();
      const run = await scanned(root, http);
      const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm", control).pathEnv, http });
      expect(outcome.result?.lockfiles[0]?.packages.map((pkg) => [pkg.failure !== undefined, pkg.output])).toEqual(Array(3).fill([true, undefined]));
    }
  });
});

describe("the hosts a registry may be on", () => {
  it("knows an address or a name that is not public by its spelling", () => {
    const hostOf = (text: string): string => new URL(`https://${text}/`).hostname;
    const internal = [
      "localhost", "LOCALHOST", "localhost.", "registry.localhost", "127.0.0.1", "127.1", "127.255.255.254", "2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1", "0.0.0.0", "0",
      "10.0.0.5", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "169.254.0.1", "100.64.0.1",
      "[::1]", "[::]", "[fc00::1]", "[fd12:3456::1]", "[fe80::1]", "[febf::1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::ffff:10.0.0.1]", "[::ffff:169.254.169.254]", "[::ffff:c0a8:101]",
      "intranet", "registry", "nexus.",
    ];
    for (const text of internal) expect([text, isNonPublicHost(hostOf(text))]).toEqual([text, true]);
    const external = ["registry.npmjs.org", "registry.npmjs.org.", "npm.pkg.github.com", "mirror.example", "8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.1.1", "169.253.1.1", "11.0.0.1", "[2606:4700::1111]", "[::ffff:8.8.8.8]", "localhost.example.com", "10.example.com"];
    for (const text of external) expect([text, isNonPublicHost(hostOf(text))]).toEqual([text, false]);
  });

  it("refuses such a registry when the repository names it, as the default or for a scope, and lets the operator name it", async () => {
    const http = osv(ADVISORIES);
    for (const line of ["registry=http://localhost:4873/", "registry=https://127.0.0.1:8443/", "@corp:registry=https://10.1.2.3/npm/", "@corp:registry=http://169.254.169.254/latest/", "registry=https://nexus/repository/npm/", "registry=https://0x7f000001/", "registry=https://2130706433/"]) {
      // (An address in brackets is not a value the filter of the repository's file keeps at all.)
      const root = npmProject({ ".npmrc": `${line}\n` });
      const run = await scanned(root, http);
      const stub = stubManager("npm");
      const before = tree(root);
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http, useRepoNpmrc: true });
      expect([line, error.code]).toEqual([line, "REGISTRY_HOST"]);
      expect(error.message).toContain("a repository does not choose a host inside the operator's network");
      expect(stub.runs()).toEqual([]);
      expect(tree(root)).toEqual(before);
    }
    // The operator's own file may name a registry on this machine (tested elsewhere with a server behind it); a public name of the repository passes.
    const fine = npmProject({ ".npmrc": "registry=https://mirror.example/\n" });
    const fineRun = await scanned(fine, http);
    const hosts = { alpha: "mirror.example", beta: "mirror.example", delta: "mirror.example" };
    expect((await fixDependencies(fineRun.runId, { root: fine, apply: true, pathEnv: stubManager("npm", { hosts }).pathEnv, http, useRepoNpmrc: true })).exitCode).toBe(0);
  });

  it("compares hosts without a trailing dot and without case", async () => {
    const http = osv(ADVISORIES);
    for (const host of ["gitlab.com.", "GitLab.COM.", "github.com.:443"]) {
      const operator = path.join(temp, `operator-dot-${host.replace(/\W/g, "")}.npmrc`);
      fs.writeFileSync(operator, `registry=https://${host}/\n`);
      const root = npmProject();
      const run = await scanned(root, http);
      expect([host, (await refusal(run.runId, { root, pathEnv: stubManager("npm").pathEnv, http, npmrc: operator })).code]).toEqual([host, "REGISTRY_HOST"]);
    }
    // The default registry written with a dot is the default registry: the entries from registry.npmjs.org pass.
    const operator = path.join(temp, "operator-dot-npmjs.npmrc");
    fs.writeFileSync(operator, "registry=https://Registry.NPMJS.org./\n");
    const root = npmProject();
    const run = await scanned(root, http);
    const outcome = await fixDependencies(run.runId, { root, apply: true, pathEnv: stubManager("npm").pathEnv, http, npmrc: operator, env: {} });
    expect(outcome.exitCode).toBe(0);
    expect(outcome.result?.lockfiles[0]?.registryHosts).toEqual(["registry.npmjs.org"]);
    expect(proxyTargetKey("registry.npmjs.org.", 443)).toBe(proxyTargetKey("REGISTRY.npmjs.org", 443));
  });

  it("does not accept a pre-release version of the package manager", async () => {
    const http = osv(ADVISORIES);
    const root = npmProject();
    const run = await scanned(root, http);
    for (const [manager, version] of [["npm", "9.0.0-pre.1"], ["npm", "11.0.0-rc.2"], ["npm", "13.0.0-alpha.0"]] as const) {
      const stub = stubManager(manager, { version });
      const error = await refusal(run.runId, { root, pathEnv: stub.pathEnv, http });
      expect([version, error.code]).toEqual([version, "MANAGER_TOO_OLD"]);
      expect(error.message).toContain(`${manager} ${version} is a pre-release: pre-release versions of the package manager are not accepted`);
      expect(stub.runs()).toEqual([]);
    }
    projectCounter += 1;
    const pnpmRoot = path.join(temp, `p${projectCounter}`);
    write(pnpmRoot, "package.json", '{\n  "name": "fixture-pnpm",\n  "version": "1.0.0",\n  "dependencies": {\n    "alpha": "^1.2.0",\n    "delta": "3.1.0"\n  }\n}\n');
    write(pnpmRoot, "pnpm-lock.yaml", PNPM_LOCK_TEXT);
    const pnpmRun = await scanned(pnpmRoot, http);
    for (const version of ["9.15.5-0", "10.2.0-rc.1", "13.0.0-alpha.0"]) {
      expect([version, (await refusal(pnpmRun.runId, { root: pnpmRoot, pathEnv: stubManager("pnpm", { version }).pathEnv, http })).message]).toEqual([version, expect.stringContaining("is a pre-release")]);
    }
    // A release of a major version above the tested ones is accepted as before.
    expect((await fixDependencies(pnpmRun.runId, { root: pnpmRoot, apply: true, pathEnv: stubManager("pnpm", { version: "13.0.0" }).pathEnv, http })).result?.lockfiles[0]?.managerVersion).toBe("13.0.0");
  });
});

describe("scan is not changed by any of it", () => {
  it("writes the same run for a project before and after a fix plan and its result files exist", async () => {
    const http = osv(ADVISORIES);
    const outputs = async (root: string): Promise<Record<string, string>> => {
      const run = await scanned(root, http);
      const normalise = (text: string): string =>
        text
          .split(run.runId).join("RUN")
          .replace(/"(?:startedAt|finishedAt)": "[^"]*"/g, '"time": ""')
          .replace(/"durationMs": \d+/g, '"durationMs": 0')
          .replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z/g, "TIME")
          .replace(/Date: [-0-9: Z]+/g, "Date")
          .replace(/Duration[^\n]*/g, "")
          .replace(/"salt":"[a-f0-9]+"/g, "")
          .replace(/"lines": "[a-f0-9]+"/g, "")
          .split(root).join("ROOT");
      return Object.fromEntries(["findings.json", "report.md", "results.sarif", "run.json", "coverage.json"].map((name) => [name, normalise(fs.readFileSync(path.join(run.runDir, name), "utf8"))]));
    };
    const root = npmProject();
    const first = await outputs(root);
    const run = await scanned(root, http);
    await fixDependencies(run.runId, { root });
    fs.writeFileSync(path.join(run.runDir, "fix-result.json"), "{}\n");
    fs.writeFileSync(path.join(run.runDir, "fix-pr.md"), "x\n");
    const second = await outputs(root);
    expect(second).toEqual(first);
  });
});

describe("the command line", () => {
  it("prints the plan with exit code 0, refuses with 2, and documents itself", async () => {
    const root = npmProject();
    const run = await scanned(root, osv(ADVISORIES));
    const cli = (args: string[], env: Record<string, string> = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, ...env } });
    const plan = cli(["fix", run.runId, "--root", root]);
    expect(plan.status).toBe(0);
    expect(plan.stdout).toContain("alpha 1.2.0 -> 1.2.5  patch, direct");
    expect(plan.stdout).toContain("Nothing was started or changed.");
    const json = JSON.parse(cli(["fix", run.runDir, "--root", root, "--json"]).stdout);
    expect(json.plan.lockfiles[0].packages).toHaveLength(3);
    const refused = cli(["fix", run.runId, "--root", root, "--apply"], { GITHUB_EVENT_NAME: "pull_request_target" });
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain("fix --apply is refused: this is a pull_request_target event");
    expect(cli(["fix", run.runId, "--root", root, "--token", "x"]).status).toBe(2);
    expect(cli(["fix"]).status).toBe(2);
    const help = cli(["--help"]).stdout;
    for (const flag of ["code-audit fix", "--apply", "--allow-overrides", "--npmrc", "--use-repo-npmrc"]) expect(help).toContain(flag);
  });
});

describe("the example workflow and the documentation", () => {
  const read = (relative: string): string => fs.readFileSync(path.join(REPO_ROOT, relative), "utf8");
  const workflow = read("examples/ci/github-fix-dependencies.yml");

  it("runs on schedule or by hand only, pins its actions, and gives the token to the last step alone", async () => {
    const body = workflow.split("\n").filter((line) => !line.trimStart().startsWith("#")).join("\n");
    expect(/^on:\n {2}schedule:\n {4}- cron: "[^"]+"\n {2}workflow_dispatch:\n\npermissions:\n {2}contents: read\n/m.test(body)).toBe(true);
    expect(body).not.toMatch(/pull_request|push:/);
    expect(body).toMatch(/jobs:\n {2}fix:\n {4}runs-on: ubuntu-latest\n {4}permissions:\n {6}contents: write\n {6}pull-requests: write\n/);
    const uses = [...body.matchAll(/uses: (\S+)/g)].map((match) => match[1] as string);
    expect(uses.length).toBe(2);
    for (const action of uses) expect(action).toMatch(/^actions\/[a-z-]+@[0-9a-f]{40}$/);
    // The same pins as the scan example.
    const scanExample = read("examples/ci/github-actions.yml");
    for (const action of uses) expect(scanExample).toContain(action);
    expect(body).toContain("persist-credentials: false");
    const steps = body.split(/\n {6}- name: /).slice(1);
    expect(steps.map((step) => step.split("\n")[0])).toEqual([
      "Refuse a ref other than the default branch",
      "Check out repository",
      "Set up Node 22",
      "Install code-audit",
      "Scan",
      "Fix dependency advisories",
      "Open or update the pull request",
    ]);
    const withToken = steps.filter((step) => /GH_TOKEN|github\.token|secrets\./.test(step));
    expect(withToken.map((step) => step.split("\n")[0])).toEqual(["Open or update the pull request"]);
    expect(withToken[0]).toContain("GH_TOKEN: ${{ secrets.CODE_AUDIT_FIX_TOKEN || github.token }}");
    expect(withToken[0]).not.toMatch(/code-audit (?:scan|fix)|npm |pnpm /);
    expect(steps[5]).toContain('code-audit fix "$run_dir" --root . --apply');
    // Started by hand from another branch, it would open a pull request of that whole branch: refused first.
    expect(steps[0]).toContain("DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}");
    expect(steps[0]).toMatch(/if \[ -z "\$DEFAULT_BRANCH" \] \|\| \[ "\$GITHUB_REF" != "refs\/heads\/\$DEFAULT_BRANCH" \]; then\n\s+echo "::error::[^\n]+\n\s+exit 1\n/);
    // File names from fix-result.json are paths, never pathspec patterns.
    expect(withToken[0]).toMatch(/env:\n(?: {10}[A-Z_]+: [^\n]+\n)* {10}GIT_LITERAL_PATHSPECS: "1"\n/);
    expect(withToken[0]).toContain("xargs -0 git add -- <");
    // No expression is expanded inside a script.
    for (const step of steps) expect(step.split("run: |")[1] ?? "").not.toContain("${{");
    expect(body).toContain("FIX_BRANCH: code-audit/fix-dependencies");
    // The repository's own rules for workflows have nothing to say about it.
    const root = path.join(temp, "workflow-scan");
    write(root, ".github/workflows/fix.yml", workflow);
    const result = await scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true, untrusted: true });
    expect([...result.findings, ...result.hotspots].map((finding) => `${finding.ruleId}:${finding.startLine}`)).toEqual([]);
  });

  it("says in every place that fix --apply is the one command that changes the project", () => {
    expect(read("action.yml")).not.toMatch(/code-audit fix|contents: write|pull-requests: write/);
    const doc = read("docs/dependency-fix.md");
    const part = (from: string, to: string): string => {
      const start = doc.indexOf(from);
      const end = doc.indexOf(to, start + from.length);
      expect([from, start >= 0, to, end > start]).toEqual([from, true, to, true]);
      return doc.slice(start, end);
    };
    // The command is marked experimental wherever it is introduced, and says what it relies on.
    expect(doc).toContain("**Status: EXPERIMENTAL.**");
    expect(read("packages/cli/src/index.ts")).toMatch(/\[--npmrc <file> \| --use-repo-npmrc\] \[--json\]\n\s+EXPERIMENTAL\. The dependency advisories/);
    expect(read("README.md")).toMatch(/\| `fix <run> \[--apply\][^\n]*\| \*\*Experimental\.\*\* /);
    expect(read("README.zh-CN.md")).toContain("**实验性功能**");
    expect(read("CHANGELOG.md").split("## [0.10.0]")[0]).toContain("**`code-audit fix` (experimental)");
    expect(read("docs/security-model.md")).toMatch(/It is\n\*\*experimental\*\*/);
    const risks = part("## Residual risks", "## The decisions, as taken");
    for (const text of ["trusts the registry host and its metadata", "not targeted are checked, not chosen", "Ignore entries and VEX statements of the project shape the targets", "`--use-repo-npmrc` hands the choice of the registry to the repository", "The project's tests are not run"]) {
      expect(risks.replace(/\s+/g, " "), text).toContain(text);
    }
    // Both layers of the confinement are described where the design and the threat model are.
    for (const file of ["docs/dependency-fix.md", "docs/security-model.md"]) {
      const text = read(file).replace(/\s+/g, " ");
      for (const phrase of ["no ssh", "127.0.0.1", "non-registry-host", "git-dependency", "--prefix=.", "$XDG_RUNTIME_DIR", "CODE_AUDIT_FIX_TMPDIR", "trusts the registry host"]) expect(text, `${file}: ${phrase}`).toContain(phrase);
    }
    for (const name of FIX_ANCESTOR_FILES) expect(doc, name).toContain(`\`${name}\``);
    // The minimum versions of the code are the ones of the table, the security model, the changelog and the help.
    expect(doc).toMatch(new RegExp(`^\\| npm \\| [^|]+\\| ${FIX_MINIMUM_VERSIONS.npm.replace(/\./g, "\\.")} \\|`, "m"));
    expect(doc).toMatch(new RegExp(`^\\| pnpm \\| [^|]+\\| ${FIX_MINIMUM_VERSIONS.pnpm.replace(/\./g, "\\.")}, and in the 10 line ${FIX_MINIMUM_IN_MAJOR.pnpm[10]?.replace(/\./g, "\\.")} \\|`, "m"));
    for (const file of ["docs/security-model.md", "CHANGELOG.md", "packages/cli/src/index.ts"]) {
      const text = read(file).replace(/\s+/g, " ");
      for (const version of [FIX_MINIMUM_VERSIONS.npm, FIX_MINIMUM_VERSIONS.pnpm, FIX_MINIMUM_IN_MAJOR.pnpm[10] as string]) expect(text, `${file}: ${version}`).toContain(version);
    }
    expect(doc).not.toMatch(/pnpm 9\.0\.0, 9\.15\.9|\| 9\.0\.0 \| 9\.0\.0, 9\.15\.9/);
    for (const host of FIX_HOSTED_GIT_HOSTS) expect(doc, host).toContain(`\`${host}\``);
    for (const name of KEPT_ENTRY_MEMBERS) expect(doc, name).toContain(`\`${name}\``);
    for (const name of PROXY_ENV_NAMES.filter((item) => /^[A-Z]|config/.test(item))) expect(doc, name).toContain(`\`${name}\``);
    // The scan change of this version is under a security heading.
    expect(read("CHANGELOG.md").split("## [0.10.0]")[0]).toMatch(/### Security\n\n- \*\*`\.code-audit-ignore` and `\.code-audit-baseline\.json` are read as\n {2}regular files of bounded size\.\*\*/);
    expect(doc).not.toMatch(/Decision needed \d|not implemented/);
    for (const text of [...fixManagerArguments("npm", "3").slice(0, -1), ...fixManagerArguments("pnpm", "9.0"), FIX_MINIMUM_VERSIONS.npm, "code-audit/fix-dependencies", "fix-result.json", "fix-pr.md"]) {
      expect(doc, text).toContain(text);
    }
    // Every code the command can give is in the tables of the document, and nothing else is.
    const rows = (text: string): string[][] => [...text.matchAll(/^\| `([^`\n]+)` \|(.*)\|$/gm)].map((match) => [match[1] as string, ...(match[2] as string).split("|").map((cell) => cell.trim())]);
    const skip = rows(part("**Listed and not touched**", "Dev dependencies are"));
    expect(skip.map((row) => row[0]).sort()).toEqual(Object.keys(FIX_SKIP_REASONS).sort());
    expect(rows(part("**Lockfiles the scan did not read.**", "**Manifests.**")).map((row) => row[0])).toEqual(Object.keys(FIX_LOCKFILE_REASONS));
    const failures = rows(part("### `failure` values", "### Writing back"));
    expect(failures.map((row) => row[0]).sort()).toEqual(Object.keys(FIX_FAILURE_REASONS).sort());
    expect(Object.fromEntries(failures.map((row) => [row[0], row[1]?.replace(/`/g, "")]))).toEqual(FIX_FAILURE_STATUS);
    const errors = rows(part("### Refusal and error codes", "## 4. Checking the change"));
    expect(errors.map((row) => row[0]).sort()).toEqual(Object.keys(FIX_ERROR_CODES).sort());
    for (const row of [...skip, ...failures, ...errors]) expect([row[0], (row[row.length - 1] ?? "").length > 10]).toEqual([row[0], true]);
    // The code never names a code that is not in its own lists.
    const source = read("packages/core/src/dependencyFix.ts");
    for (const match of source.matchAll(/(?:refuse\([\s\S]{0,1200}?|new DependencyFixError\([\s\S]{0,1200}?),\s*"([A-Z_]+)",?\s*\)/g)) expect(Object.keys(FIX_ERROR_CODES), match[1]).toContain(match[1]);
    expect(doc.replace(/\s+/g, " ")).toContain(FIX_TESTS_STATEMENT);
    expect(read("README.md")).toMatch(/\| `fix <run> \[--apply\]/);
    expect(read("docs/security-model.md")).toContain("## Changing the project: `code-audit fix`");
    expect(read("docs/github-action.md")).toContain("examples/ci/github-fix-dependencies.yml");
    // "code-audit changes no file" is said of verify-fix only, with the exception named.
    expect(read("docs/reports.md")).toMatch(/`verify-fix` changes no file[^.]*\./);
    expect(read("docs/reports.md")).toContain("`code-audit fix --apply`");
    expect(read("packages/core/src/fixVerify.ts")).toContain("the one command\n * that does is `code-audit fix --apply`");
    expect(read("CHANGELOG.md").split("## [0.10.0]")[0]).toContain("`code-audit fix`");
  });
});
