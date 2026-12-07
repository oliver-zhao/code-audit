#!/usr/bin/env node
// Is the version in the source released everywhere? Compares
//   - the version of the four package.json files,
//   - the git tag v<version> (it must exist and hold the same version),
//   - the version of the three packages on the npm registry.
// Exit code 0 when all agree, 1 when something differs (each difference on
// one line), 2 when a check could not be made.
//
//   node scripts/check-release.mjs            # the version in package.json
//   node scripts/check-release.mjs --no-npm   # before publishing: source and tag only
//
// The registry is asked for the public package names only.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const withNpm = !process.argv.includes("--no-npm");
const unknown = process.argv.slice(2).filter((arg) => arg !== "--no-npm");
if (unknown.length > 0) {
  process.stderr.write(`check-release: unknown argument: ${unknown[0]}\n`);
  process.exit(2);
}

const manifest = (file) => JSON.parse(fs.readFileSync(path.join(root, file), "utf8"));
const version = manifest("package.json").version;
const packages = ["packages/core", "packages/mcp", "packages/cli"].map((dir) => manifest(`${dir}/package.json`));
const problems = [];
let failed = false;

for (const pkg of packages) {
  if (pkg.version !== version) problems.push(`${pkg.name}: package.json says ${pkg.version}, the root package.json ${version}`);
}

const git = (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const tag = `v${version}`;
let hasTag = false;
try {
  git(["rev-parse", "--git-dir"]);
  try {
    git(["rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`]);
    hasTag = true;
  } catch {
    problems.push(`there is no git tag ${tag} in this clone (git fetch --tags?)`);
  }
} catch {
  failed = true;
  process.stderr.write("check-release: git is not available, or this is not a git clone\n");
}
if (hasTag) {
  for (const file of ["package.json", "packages/core/package.json", "packages/mcp/package.json", "packages/cli/package.json"]) {
    try {
      const tagged = JSON.parse(git(["show", `refs/tags/${tag}:${file}`])).version;
      if (tagged !== version) problems.push(`tag ${tag}: ${file} holds version ${tagged}`);
    } catch {
      problems.push(`tag ${tag}: ${file} cannot be read`);
    }
  }
  if (withNpm) {
    // A tag that exists here only was never released.
    try {
      if (git(["ls-remote", "--tags", "origin", `refs/tags/${tag}`]) === "") problems.push(`tag ${tag} is not on the remote "origin" (git push origin ${tag})`);
    } catch {
      failed = true;
      process.stderr.write(`check-release: could not ask the remote "origin" for tag ${tag}\n`);
    }
  }
}

if (withNpm) {
  for (const pkg of packages) {
    try {
      // Is exactly this version published? (`npm view <name> version` would
      // give the `latest` dist-tag, which a later release moves.)
      const out = execFileSync("npm", ["view", `${pkg.name}@${version}`, "version", "--json"], {
        cwd: root,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        shell: process.platform === "win32",
      }).trim();
      const published = out === "" ? undefined : JSON.parse(out);
      if (published !== version) problems.push(`${pkg.name}: ${version} is not on npm`);
    } catch (error) {
      const text = `${error.stdout ?? ""}${error.stderr ?? ""}`;
      if (/E404|404 Not Found|is not in this registry/i.test(text)) {
        problems.push(`${pkg.name}: ${version} is not on npm`);
      } else {
        failed = true;
        process.stderr.write(`check-release: could not ask npm about ${pkg.name} (no network?)\n`);
      }
    }
  }
}

for (const problem of problems) process.stdout.write(`MISMATCH ${problem}\n`);
if (failed) process.exit(2);
if (problems.length > 0) process.exit(1);
process.stdout.write(`release ${version}: package.json files, tag ${tag}${withNpm ? " and the three npm packages" : ""} agree\n`);
