# Releasing

A release is three things with one version: the git tag `vX.Y.Z`, the GitHub
Release, and the three npm packages (`@s2stech/code-audit-core`,
`@s2stech/code-audit-mcp`, `@s2stech/code-audit`). It is finished only when
all three exist: the GitHub Action builds from the tag, and every other way
of running code-audit (`npm i -g @s2stech/code-audit`, `npx`, GitLab CI)
installs from npm. 0.8.0 was tagged and not published, so its new command was
missing for everyone who installed from npm.

`node scripts/check-release.mjs` is the last step: it compares the version in
the source, the tag and the registry, and exits 1 with one line for each
difference.

## Steps

1. **Version.** The same `X.Y.Z` in the four `package.json` files,
   `TOOL_VERSION` (`packages/core/src/meta.ts`), the Claude Code plugin
   manifest and the marketplace manifest (a test checks that they agree), and
   in the documentation that names the current version. In `CHANGELOG.md`:
   the heading `## [X.Y.Z] - <date>` under `## [Unreleased]`, and the two
   link lines at the end of the file.
2. **The released skill.** Copy `skills/code-audit/SKILL.md` to
   `packages/core/test/recorded/released-skills/vX.Y.Z.SKILL.md`. When the
   skill text changed since the last release, add its hash to
   `SKILL_HISTORY` in `packages/cli/src/install.ts`.
3. **Tests**, all of them, on both supported Node.js versions:

   ```sh
   pnpm build && pnpm test
   npx -y node@22 node_modules/vitest/vitest.mjs run
   node scripts/check-licenses.mjs
   pnpm run pack:verify
   ```

   `pack:verify` packs the three packages, installs the tarballs into an
   empty directory and runs the installed commands: what npm will serve.
4. **Commit and push** to `master`, and wait for CI on that commit (Node.js
   22 and 24 on Linux and macOS, and the Action scanning this repository).
5. **Tag and GitHub Release**, on the commit CI passed:

   ```sh
   git tag -a vX.Y.Z -m "code-audit X.Y.Z" && git push origin vX.Y.Z
   gh release create vX.Y.Z --title "code-audit X.Y.Z" --notes-file <the CHANGELOG section>
   ```

6. **npm**, from a clean clone of the tag, so that what is published is what
   is tagged:

   ```sh
   git clone --depth 1 --branch vX.Y.Z https://github.com/oliver-zhao/code-audit.git code-audit-release
   cd code-audit-release && pnpm install --frozen-lockfile && pnpm build
   npm whoami                 # 401: run `npm login` first
   pnpm -r publish --access public --no-git-checks
   ```

   pnpm publishes the three packages in dependency order and replaces
   `workspace:*` with the version. The account uses two-factor
   authentication: the command prints a link that has to be approved in a
   browser within a few minutes (one approval covers the three packages). A
   `404` on `PUT` means the login expired. The registry needs some minutes
   after "Published" before the new version installs.
7. **Check:**

   ```sh
   node scripts/check-release.mjs
   npx -y @s2stech/code-audit@X.Y.Z --version      # in an empty directory
   ```

A version that was published cannot be published again, and a tag that was
pushed is not moved: a mistake found after step 5 is fixed in the next patch
version.
