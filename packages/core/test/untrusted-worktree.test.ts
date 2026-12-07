import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildBaseline, serializeBaseline } from "../src/baseline.js";
import { readGitFile, repositoryBoundary } from "../src/git.js";
import { scanProject } from "../src/scan.js";

// `--untrusted` with operator files in a linked worktree or a submodule,
// where `.git` is a file. Until 0.7.1 every gitfile made the scan refuse
// --ignore-file, --baseline and --vex, so a CI result could not be
// reproduced in a `git worktree`.

// Outside this project's own checkout: the walk up from a gitfile goes on to
// the first `.git` directory, and the test directories of the other suites
// lie inside the repository of code-audit itself.
const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-test-worktree-")));
afterAll(() => fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_SYSTEM: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.com",
  GIT_COMMITTER_NAME: "t",
  GIT_COMMITTER_EMAIL: "t@example.com",
  GIT_ALLOW_PROTOCOL: "file",
};

function git(args: string[], cwd: string): string {
  const result = spawnSync("git", args, { cwd, encoding: "utf8", env: GIT_ENV });
  if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
  return result.stdout;
}

function write(root: string, rel: string, text: string): void {
  const target = path.join(root, rel);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, text);
}

function makeRepo(name: string, files: Record<string, string>): string {
  const repo = path.join(temp, name);
  fs.mkdirSync(repo, { recursive: true });
  git(["init", "-q", "-b", "main"], repo);
  for (const [rel, text] of Object.entries(files)) write(repo, rel, text);
  git(["add", "-A"], repo);
  git(["commit", "-qm", "init"], repo);
  return repo;
}

const APP = "import os\n\ndef run(cmd):\n    os.system(cmd)\n";
const IGNORE_ALL = 'version: 1\nignore:\n  - paths: ["**"]\n    reason: "operator"\n';

const scan = (root: string, name: string, extra: Record<string, unknown> = {}) =>
  scanProject({ root, out: path.join(temp, `out-${name}`), offline: true, engines: ["builtin"], formats: ["json"], untrusted: true, ...extra });

const suppressedByFile = (run: Awaited<ReturnType<typeof scan>>): number =>
  [...run.findings, ...run.hotspots].filter((finding) => finding.suppression?.source === "ignore-file").length;

describe("gitfiles", () => {
  it("accepts a linked worktree and applies operator files from outside it", async () => {
    const main = makeRepo("wt-main", { "app.py": APP });
    const worktree = path.join(temp, "wt-linked");
    git(["worktree", "add", "-q", worktree, "-b", "feature"], main);
    expect(fs.lstatSync(path.join(worktree, ".git")).isFile()).toBe(true);
    expect(readGitFile(worktree)).toMatchObject({ kind: "worktree" });
    expect(repositoryBoundary(worktree)).toEqual({ tops: [worktree] });

    const operator = path.join(temp, "wt-operator.yml");
    fs.writeFileSync(operator, IGNORE_ALL);
    const control = await scan(worktree, "wt-control");
    expect(control.findings.length + control.hotspots.length).toBeGreaterThan(0);
    const applied = await scan(worktree, "wt-applied", { ignoreFile: operator });
    expect(suppressedByFile(applied)).toBe(control.findings.length + control.hotspots.length);
    expect(applied.warnings.join("\n")).toContain(`--untrusted: applied the ignore file given with --ignore-file: ${operator}`);
    expect(applied.warnings.join("\n")).not.toMatch(/gitfile/);

    // A baseline outside the worktree is applied as well.
    const baseline = path.join(temp, "wt-baseline.json");
    fs.writeFileSync(baseline, serializeBaseline(buildBaseline(control.findings, new Date(0).toISOString(), "code-audit test")));
    const withBaseline = await scan(worktree, "wt-baseline", { baseline });
    expect(withBaseline.warnings.join("\n")).toContain(`--untrusted: applied the baseline given with --baseline: ${baseline}`);
    expect(withBaseline.findings.every((finding) => finding.baselineState === "existing")).toBe(true);

    // The main checkout is another work tree: a file there is the operator's
    // (a CI job keeps the base commit there).
    write(main, "ci-ignore.yml", IGNORE_ALL);
    const fromMain = await scan(worktree, "wt-from-main", { ignoreFile: path.join(main, "ci-ignore.yml") });
    expect(suppressedByFile(fromMain)).toBeGreaterThan(0);

    // A file inside the worktree belongs to the audited repository, also
    // when a subdirectory of the worktree is the root.
    write(worktree, "inside.yml", IGNORE_ALL);
    write(worktree, "pkg/app.py", APP);
    for (const [root, name] of [
      [worktree, "wt-inside"],
      [path.join(worktree, "pkg"), "wt-inside-sub"],
    ] as const) {
      const refused = await scan(root, name, { ignoreFile: path.join(worktree, "inside.yml") });
      expect(suppressedByFile(refused)).toBe(0);
      expect(refused.warnings.join("\n")).toMatch(/--ignore-file is not applied with --untrusted: it is inside the audited directory or its git work tree/);
    }
  });

  it("accepts a submodule and counts the superproject as the repository", async () => {
    const library = makeRepo("sm-library", { "lib.py": APP });
    const superproject = makeRepo("sm-super", { "README.md": "x\n", "operator.yml": IGNORE_ALL });
    git(["-c", "protocol.file.allow=always", "submodule", "add", "-q", library, "vendor-lib"], superproject);
    const submodule = path.join(superproject, "vendor-lib");
    expect(fs.lstatSync(path.join(submodule, ".git")).isFile()).toBe(true);
    expect(readGitFile(submodule)).toMatchObject({ kind: "submodule" });
    expect(repositoryBoundary(submodule)).toEqual({ tops: [submodule, superproject] });

    const operator = path.join(temp, "sm-operator.yml");
    fs.writeFileSync(operator, IGNORE_ALL);
    const applied = await scan(submodule, "sm-applied", { ignoreFile: operator });
    expect(suppressedByFile(applied)).toBeGreaterThan(0);
    // A file in the superproject is part of the same checkout: refused.
    const refused = await scan(submodule, "sm-refused", { ignoreFile: path.join(superproject, "operator.yml") });
    expect(suppressedByFile(refused)).toBe(0);
    expect(refused.warnings.join("\n")).toMatch(/--ignore-file is not applied with --untrusted/);
  });

  it("refuses a gitfile that points anywhere else", async () => {
    const other = makeRepo("bad-other", { "x.txt": "x\n" });
    const operator = path.join(temp, "bad-operator.yml");
    fs.writeFileSync(operator, IGNORE_ALL);
    const main = makeRepo("bad-main", { "app.py": APP });
    const linked = path.join(temp, "bad-linked");
    git(["worktree", "add", "-q", linked, "-b", "other"], main);
    const linkedGitDir = (fs.readFileSync(path.join(linked, ".git"), "utf8").match(/^gitdir: (.+)\n$/) as RegExpMatchArray)[1] as string;

    const cases: Array<[name: string, content: string | undefined, reason: RegExp]> = [
      // Another repository's git directory (the attack of difflines N2).
      ["other-repo", `gitdir: ${path.join(other, ".git")}\n`, /neither a linked worktree nor a submodule/],
      // The git directory of someone else's linked worktree.
      ["other-worktree", `gitdir: ${linkedGitDir}\n`, /belongs to another directory/],
      ["missing", `gitdir: ${path.join(temp, "no-such-dir")}\n`, /does not exist/],
      ["not-git", `gitdir: ${temp}\n`, /not a git directory/],
      ["two-lines", `gitdir: ${linkedGitDir}\ngitdir: ${path.join(other, ".git")}\n`, /not a single `gitdir: <path>` line/],
      ["garbage", "worktree = /\n", /not a single `gitdir: <path>` line/],
      ["empty", "", /not a single `gitdir: <path>` line/],
      ["huge", `gitdir: ${"a/".repeat(4000)}\n`, /not a small regular text file/],
      ["symlink", undefined, /not a small regular text file/],
    ];
    for (const [name, content, reason] of cases) {
      const root = path.join(temp, `bad-${name}`);
      write(root, "app.py", APP);
      if (content === undefined) fs.symlinkSync(path.join(linked, ".git"), path.join(root, ".git"));
      else fs.writeFileSync(path.join(root, ".git"), content);
      const read = readGitFile(root);
      expect([name, "error" in read ? reason.test(read.error) : read]).toEqual([name, true]);
      expect(repositoryBoundary(root).refused?.gitFile).toBe(path.join(root, ".git"));
      const run = await scan(root, `bad-${name}`, { ignoreFile: operator });
      expect([name, suppressedByFile(run)]).toEqual([name, 0]);
      expect(run.warnings.join("\n")).toMatch(/--ignore-file, --baseline and --vex are not applied with --untrusted: .*is a file \(a gitfile\) and /);
      expect(run.warnings.join("\n")).toMatch(/boundary of the audited repository cannot be determined/);
    }
  });

  it("does not let a gitfile in a subdirectory hide the repository around it", async () => {
    // The audited repository plants a valid-looking linked-worktree gitfile
    // in `sub/` (git directory and back pointer fabricated inside the tree)
    // so that `sub/` looks like its own work tree; the operator's scan of
    // `sub/` is then given a file from the repository above it.
    const repo = makeRepo("plant-repo", { "sub/app.py": APP, "hide.yml": IGNORE_ALL });
    const fake = path.join(repo, "fake-gitdir");
    write(fake, "HEAD", "ref: refs/heads/main\n");
    write(fake, "commondir", "../.git\n");
    write(fake, "gitdir", `${path.join(repo, "sub", ".git")}\n`);
    fs.writeFileSync(path.join(repo, "sub", ".git"), `gitdir: ${fake}\n`);
    const sub = path.join(repo, "sub");
    expect(readGitFile(sub)).toMatchObject({ kind: "worktree" });
    // The walk goes on to the `.git` directory above.
    expect(repositoryBoundary(sub)).toEqual({ tops: [sub, repo] });
    const run = await scan(sub, "plant", { ignoreFile: path.join(repo, "hide.yml") });
    expect(suppressedByFile(run)).toBe(0);
    expect(run.warnings.join("\n")).toMatch(/--ignore-file is not applied with --untrusted: it is inside the audited directory or its git work tree/);
  });

  it("stops at the first .git directory and reads nothing without one", () => {
    const repo = makeRepo("walk-repo", { "a/b/c.txt": "x\n" });
    expect(repositoryBoundary(path.join(repo, "a", "b"))).toEqual({ tops: [repo] });
    const plain = path.join(temp, "walk-plain", "x");
    fs.mkdirSync(plain, { recursive: true });
    expect(repositoryBoundary(plain)).toEqual({ tops: [] });
    expect(repositoryBoundary(path.join(temp, "does-not-exist")).refused).toBeUndefined();
  });
});
