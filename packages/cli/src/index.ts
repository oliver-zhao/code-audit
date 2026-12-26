#!/usr/bin/env node
import {
  ALL_ENGINES,
  ALL_FORMATS,
  CONFIDENCES,
  SEVERITIES,
  TOOL_VERSION,
  allowSensitiveRoot,
  appendFileNoFollow,
  cleanupSkillTempDirs,
  renderSkillText,
  scanSkill,
  buildBaseline,
  countOptionsOf,
  defaultOpengrepRulesDir,
  defaultRulesDir,
  discoverTools,
  monorepoRootDir,
  loadOpengrepRules,
  loadRules,
  renderRunScopeText,
  renderStepSummaryMarkdown,
  renderSummaryText,
  renderAnnotations,
  renderWarningAnnotations,
  runPolicy,
  scanProject,
  type BaselineComparison,
  type Confidence,
  type EngineName,
  type ReportFormat,
  type Severity,
  initRunVerdicts,
  importIntoRun,
  VERIFY_SECRETS_NOTICE,
  verifySecretsRefusal,
  generateSbom,
  writeFileAtomicNoFollow,
  SBOM_FORMATS,
  SBOM_RUN_FILE,
  type SbomFormat,
} from "@s2stech/code-audit-core";
import { runMcpServer } from "@s2stech/code-audit-mcp";
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_MCP_COMMAND,
  INSTALL_HOSTS,
  bundledMcpCommand,
  inspectInstall,
  installAdapter,
  resolveCommand,
  uninstallAdapter,
  type InstallAction,
  type InstallHost,
  type ProjectInstallStatus,
} from "./install.js";
import { isQueryCommand, runFixCommand, runQueryCommand, runVerifyFixCommand } from "./query.js";
import { reportLocationLines, scanProgressLine, terminalWarnings } from "./scanOutput.js";

class CliError extends Error {}

const USAGE = `code-audit ${TOOL_VERSION}

Usage:
  code-audit scan <path> [--profile quick|standard] [--format md,json,sarif,html]
                        [--out <dir>] [--offline] [--no-external]
                        [--engines builtin,opengrep,semgrep,osv-scanner,gitleaks,trivy,trufflehog]
                        [--fail-on info|low|medium|high|critical]
                        [--min-confidence low|medium|high] [--lang en|zh]
                        [--rules <dir>] [--ignore-file <path>] [--no-ignore-file]
                        [--no-inline-ignore] [--include-tests] [--include-dev]
                        [--include-placeholders] [--untrusted]
                        [--typosquat-transitive]
                        [--baseline <file>] [--no-baseline] [--fail-on-existing]
                        [--since <git-ref> [--diff-lines]] [--ci] [--latest-link]
                        [--allow-sensitive-root]
                        [--history[=<ref>|<ref>..<ref>|<ref>...<ref>]]
                        [--import <sarif-file>]... [--trivy-terraform] [--verify-secrets]
                        [--vex <file>]... [--no-repo-vex] [--vex-max-age <days>]
                        [--sbom cyclonedx|spdx[=<file>]] [--license-policy <file>]
                        [--license-from-installed] [--fail-on-license]
                        [--sbom-include-tests]
  code-audit sbom <path> [--format cyclonedx|spdx] [--output <file>]
                        [--license-from-installed] [--sbom-include-tests]
                        [--allow-sensitive-root]
  code-audit import <sarif-file>... [--into <run-id|run-dir>] [--root <dir>]
                        [--tool-name <name>] [--max-sarif-mib <n>] [--json]
                        without --into: [--out <dir>] [--format md,json,sarif,html]
                        [--fail-on <s>] [--min-confidence <c>] [--lang en|zh]
                        [--untrusted] [--no-baseline] [--no-ignore-file]
                        [--include-tests] [--rules <dir>]
  code-audit skill <target> [--recursive] [--format md,json,sarif] [--out <dir>]
                        [--offline] [--engines ...] [--rules <dir>] [--json]
                        [--allow-sensitive-root]
                        [--strict-evidence]
  code-audit baseline <run-id|run-dir> [--output <file>]
  code-audit upload <run-id|run-dir> --to <url> [--commit <sha>] [--branch <name>]
                        [--dry-run] [--root <dir>]
                        send the summary of a run (counts, and for each
                        finding its rule, severity, location and title; never
                        evidence or a secret value) to a monitoring service.
                        The token is read from CODE_AUDIT_UPLOAD_TOKEN only
                        (--token is refused: an argument is visible in the
                        process list and in CI logs).
                        --dry-run prints what would be sent and sends nothing.
                        <out>/latest of scan --latest-link is accepted as the
                        run: the run it is a copy of is reported.
                        Exit code 0 also when the service cannot be reached
                        (a warning is printed); 2 for a usage error
  code-audit status <run-id|run-dir> [--root <dir>] [--json]
  code-audit findings <run-id|run-dir> [--kind finding|hotspot|all]
                        [--severity <s>] [--status <s>] [--language <l>]
                        [--min-confidence low|medium|high] [--limit N]
                        [--cursor <c>] [--json]
  code-audit read <run-id|run-dir> <file> [--start N] [--end N] [--json]
  code-audit search <run-id|run-dir> <pattern> [--glob <g>] [--regex]
                        [--max-results N] [--timeout-ms N] [--json]
  code-audit verdict <run-id|run-dir> <finding-id|fingerprint>
                        --status confirmed|likely|needs_review|false_positive|proof_gap
                        --rationale <text> [--evidence-line <text>]
                        [--actor <name>] [--reviewer <name>] [--json]
                        [--role primary|independent|human]
                        [--independence subagent|same-session] [--replace]
                        [--trace <file:line:role[:note]>]... [--control <file:line[:note]>]
                        [--missing <text>] [--cwe <CWE-n>]
                        --role human: a person's decision; needs --replace and
                        --reviewer, an interactive terminal and the finding id
                        typed back, and is refused in a coding agent's shell
  code-audit add-finding <run-id|run-dir> --rationale <text>
                        [--file <f> --start N [--end N] --title <t>
                         --severity <s> --cwe <cwe> [--confidence <c>]
                         [--source <s>] [--rule-id <id>] [--reviewer <name>]]
                        [--promote <hotspot-id|fingerprint>] [--json]
  code-audit report <run-id|run-dir> [--format md|json|sarif|html|summary]
                        [--output <file>] [--json]
  code-audit surface <run-id|run-dir> [--state all|open|unexamined|self_reported]
                        [--kind <k>] [--file <glob>] [--without-hint]
                        [--entry <id>] [--json]
                        [--add-file <f> --add-line N --add-path <p>
                         [--add-method <m>] [--add-kind <k>]
                         [--add-handler <h>] [--note <t>] [--reviewer <name>]]
                        list the entry points of a run (routes, mounts, MCP
                        tools) and what was concluded about each; an entry
                        without a recorded conclusion is unexamined
  code-audit cover <run-id|run-dir> <entry-id|project>
                        --area <a>[,<a>...] --conclusion reported|no_issue|not_applicable|follow_up
                        [--note <text>] [--finding <id>] [--file <f> --line N]
                        [--reviewer <name>] [--json]
                        record a conclusion for an entry and check areas
  code-audit verify-fix <run-id|run-dir> <finding-id|fingerprint> | --all
                        [--offline] [--allow-rules-change] [--json]
                        re-run the engine of a finding on the working tree:
                        still_vulnerable, not_detected or inconclusive
                        (appended to verdicts.json); not_detected is NOT proof
                        of a fix: read the change. --all checks every
                        confirmed or likely finding; exit 0 only when every
                        check is not_detected without a residue warning
  code-audit fix <run-id|run-dir> [--apply] [--allow-overrides]
                        [--npmrc <file> | --use-repo-npmrc] [--json]
                        EXPERIMENTAL. The dependency advisories of a run that
                        a patch or minor upgrade closes (npm package-lock.json,
                        pnpm pnpm-lock.yaml). Without --apply: the plan, read
                        from the run; nothing is started, queried or written.
                        --apply needs npm 9.0.0 or pnpm 9.15.5 (10.2.0 in
                        the 10 line) or later. It asks OSV.dev about the
                        lockfile as it is (the
                        targets come from every advisory of that answer the
                        project does not set aside), runs npm or pnpm (found
                        on PATH outside the repository and the git work trees
                        around it) on a copy outside the repository (install
                        scripts off, lockfile only, repository configuration
                        not copied; no git or ssh on its PATH, and no host
                        but the registry in use, through a proxy of this
                        command on 127.0.0.1),
                        checks the result with a second OSV.dev query and
                        writes the lockfile (and package.json where a declared
                        range must rise) back; fix-result.json and fix-pr.md
                        go to the run directory. This is the only command
                        that changes a file of the audited project. Refused
                        for a run scanned with --untrusted, on pull request
                        events, for a run that was applied before, and for a
                        project with a dependency that is not a registry
                        version, range or tag (git, a URL, a path) or a
                        workspace pattern that leaves the project.
                        --allow-overrides: force a transitive package
                        with an override when its parent's range does not
                        allow the fixed version. --npmrc: registry
                        configuration from a file outside the project.
                        --use-repo-npmrc: the registry and credential
                        settings of the repository's own .npmrc, written
                        anew; the registry it names is then trusted.
                        CODE_AUDIT_FIX_TMPDIR: the directory the copy is
                        made in, instead of one the command chooses.
                        Resolution trusts the registry and its metadata;
                        the project's tests are not run
                        (docs/dependency-fix.md, "Residual risks").
                        Exit code 0: plan printed, or everything targeted was
                        changed; 1: something targeted was not; 2: refused or
                        failed, nothing written
  Run commands (status ... report, verify-fix, fix) also accept:
                        [--root <dir>]   audit root; required to read project
                                         files when the run directory is not
                                         <root>/.audit/<run-id>
                        [--rules <dir>]  rule set for this command (default:
                                         the bundled rules)
                        [--allow-sensitive-root]  read project files of a run
                                         whose root is a credential directory
  search: a --regex search is interrupted after --timeout-ms (default 2000,
          at most 60000) and fails with SEARCH_TIMEOUT; without --regex the
          pattern is literal text.
  code-audit mcp [--base <dir>]         stdio MCP server (same as code-audit-mcp);
                                        audits only inside <dir> (default: the
                                        working directory, or CODE_AUDIT_MCP_BASE)
  code-audit install --host opencode|dsh|claude-code|codex [--project <dir>]
                        [--mcp-command <path> | --absolute] [--force] [--dry-run]
                        [--path-env | --no-path-env]  (opencode: write this
                        shell's PATH as environment.PATH of the server entry;
                        default: with an absolute MCP command)
  code-audit install --uninstall --host <host> [--project <dir>] [--dry-run]
  code-audit doctor [--project <dir>] [--json]
  code-audit --help | -h                (also after any command)
  code-audit --version | -V

Scan options:
  --out <dir>            write the run to <dir>/<run-id> (default <path>/.audit)
  --format <list>        report files to write: md,json,sarif,html (default: all)
  --offline              no network: no OSV.dev queries and no Maven Central
                         lookups; dependencies are listed, not checked
  --no-external          built-in engines only (same as --engines builtin)
  --engines <list>       engines to run; default: builtin plus every installed
                         external scanner (opengrep is preferred over semgrep)
  --fail-on <severity>   lowest severity that makes the exit code 1 (default high)
  --min-confidence <c>   lowest confidence counted in the headline and the exit
                         code (default medium)
  --lang en|zh           report language (default en)
  --rules <dir>          load rules from <dir> instead of the bundled rule set
  --ignore-file <path>   ignore file to use (default <path>/.code-audit-ignore)
  --no-ignore-file       do not apply an ignore file
  --no-inline-ignore     do not honour code-audit:ignore comments
  --include-tests        do not lower confidence in test/docs/example/vendored paths
  --include-dev          count dev and optional dependency advisories at full weight
  --include-placeholders report placeholder-looking secrets at normal confidence
  --typosquat-transitive also compare transitive lockfile dependencies with
                         popular package names (default: direct ones only)
  --baseline <file>      baseline to compare with (default
                         <path>/.code-audit-baseline.json when present)
  --no-baseline          do not use a baseline
  --fail-on-existing     findings already in the baseline count toward the exit code
  --since <git-ref>      report only findings in files changed since the ref
  --history[=<range>]    also scan the git history for secrets (needs gitleaks
                         or trufflehog; skipped without both; both run when both
                         are installed): every commit reachable from any
                         ref, or the range <ref>, <ref>..<ref> or <ref>...<ref>.
                         Runs in an isolated clone; at most 10000 commits
                         (CODE_AUDIT_HISTORY_MAX_COMMITS) and 5 minutes. A
                         shallow clone is scanned only partially: fetch the full
                         history first (fetch-depth: 0 in GitHub Actions)
  --verify-secrets       let TruffleHog check each secret it finds with the
                         provider (sends the secrets over the network to third
                         parties; off by default; refused with --offline,
                         --profile quick and --untrusted, never over MCP)
  --diff-lines           with --since: report only findings on lines added or
                         changed since the ref (dependency and secret findings
                         are kept per file)
  --ci                   CI output: annotations (GitHub Actions) and a Markdown summary
  --latest-link          also copy the reports to <out>/latest/
  --allow-sensitive-root audit a credential or configuration directory (~/.ssh,
                         ~/.aws, ~/.config, /etc, ...) or one below it; refused
                         without this flag
  --strict-evidence      every verdict of this run needs structured evidence
                         (trace, control or missing; see docs/mcp.md)
  --import <sarif-file>  also import the results of another scanner's SARIF 2.1.0
                         file (repeatable; at most 20 files, 64 MiB each and
                         50000 results); see docs/sarif-import.md
  --sbom <fmt>[=<file>]  also write a software bill of materials of the parsed
                         dependencies into the run (sbom.cdx.json for cyclonedx,
                         CycloneDX 1.6; sbom.spdx.json for spdx, SPDX 2.3) and,
                         with =<file>, a copy to <file>
  --license-policy <file> license policy (allow/deny/review lists; default
                         <path>/.code-audit-license.yml, never read with
                         --untrusted); violations are license-denied /
                         license-review / license-unknown findings, outside the
                         security counts; see docs/sbom-licenses.md
  --license-from-installed  also read licenses from installed dependencies
                         (node_modules/*/package.json, .venv site-packages)
  --fail-on-license      license findings count toward the exit code (same
                         --fail-on and --min-confidence thresholds)
  --sbom-include-tests   keep lockfiles in test, example and docs paths in the
                         SBOM and the license check (left out by default;
                         always kept with --untrusted)
  --vex <file>           apply an OpenVEX v0.2.0 or CycloneDX VEX document to the
                         dependency findings (repeatable; at most 64 files of
                         8 MiB): not_affected suppresses the finding (listed,
                         not counted), fixed in the installed version too;
                         see docs/vex.md. vex.json and .vex/*.json of the
                         target are read as well (never with --untrusted)
  --no-repo-vex          do not read vex.json and .vex/*.json of the target
  --vex-max-age <days>   warn about VEX statements older than this (default 365;
                         0 turns the warning off); they are still applied
  --trivy-terraform      also run Trivy's Terraform scanner (off by default: it
                         downloads remote modules named in the scanned files);
                         refused with --offline, --profile quick and --untrusted
  --profile <name>       standard (default): every installed engine, OSV.dev lookups;
                         quick: built-in engines only, no network (same as
                         --no-external --offline; --engines still applies)

Vetting a skill or plugin before install (code-audit skill):
  <target>     a directory, a SKILL.md, a .zip/.tar/.tar.gz/.tgz archive (checked
               before unpacking: no links, traversal or duplicate paths, size and
               ratio limits) or an https:// / ssh:// / user@host:path git URL
               (shallow clone, no hooks or submodules; refused with --offline)
  --recursive  give a verdict for every directory below <target> that holds a
               SKILL.md or a plugin manifest
  --json       print the verdict document (skill.json) instead of text
  Always audited as untrusted. Verdict per package: DO_NOT_INSTALL, REVIEW,
  INCOMPLETE or SAFE_TO_INSTALL (no known risk patterns found; not a guarantee
  of safety). Default engines: builtin plus installed opengrep and gitleaks.
  The run is written to --out or ./.audit, never into the package or a
  temporary copy (removed afterwards). A SKILL.md target scans its directory. Exit code 0 only when every
  package is SAFE_TO_INSTALL, 1 otherwise, 2 on errors.

Importing SARIF of other scanners (code-audit import):
  Results of CodeQL, Semgrep, Trivy, Checkov, Snyk and other SARIF 2.1.0
  writers become findings with rule ids import:<tool>:<rule>. Only locations
  inside the audit root (--root, default the working directory) are kept; the
  evidence is read from the files themselves and redacted. Without --into a new
  run that holds only the imported results is written (exit code as for scan);
  with --into the results are added to that run, merged with findings on the
  same lines and CWE, and its files are rendered again (exit code 0).
  --tool-name <name>  engine name import:<name> instead of the SARIF tool name
  --max-sarif-mib <n> total size of the SARIF files of one import (default 64)

Auditing a repository you do not trust:
  --untrusted  ignore everything the audited repository could use to lower the
               result: implies --no-ignore-file --no-baseline --no-inline-ignore
               --include-tests --include-dev --include-placeholders (the
               name = "value" and URL-credential heuristics keep their
               lowering in test paths and for placeholder or made-up values
               unless those flags are given too), scans
               default-excluded directories (build, dist, vendor, ...; not .git)
               and the tool's own adapter files and earlier reports.
               An --ignore-file, --baseline or --vex given as an absolute
               path OUTSIDE the target still applies (a file kept by the CI
               maintainer, e.g. taken from the base commit of a PR); the
               target's own vex.json and .vex/ are not read.

Exit codes:
  0  completed and no finding reached the thresholds
  1  at least one finding reached --fail-on and --min-confidence
  2  runtime error (arguments, path, rule loading, ...)
`;

interface ToolMeta {
  name: string;
  url: string;
  install: string;
}

const TOOL_META: ToolMeta[] = [
  {
    name: "opengrep",
    url: "https://github.com/opengrep/opengrep",
    install: "install opengrep with your package manager or from the release page",
  },
  {
    name: "semgrep",
    url: "https://semgrep.dev",
    install: "install semgrep with your package manager (pipx install semgrep)",
  },
  {
    name: "osv-scanner",
    url: "https://google.github.io/osv-scanner/",
    install: "install osv-scanner with your package manager or from the release page",
  },
  {
    name: "gitleaks",
    url: "https://github.com/gitleaks/gitleaks",
    install: "install gitleaks with your package manager or from the release page",
  },
  {
    name: "trivy",
    url: "https://trivy.dev",
    install: "optional (misconfigurations and licenses): install trivy with your package manager or from the release page",
  },
  {
    name: "trufflehog",
    url: "https://github.com/trufflesecurity/trufflehog",
    install: "install trufflehog with your package manager or from the release page (AGPL-3.0; run as a separate program only)",
  },
];

function takeValue(args: string[], index: number, flag: string): string {
  const value = args[index];
  if (!value || value.startsWith("--")) {
    throw new CliError(`${flag} requires a value`);
  }
  return value;
}

interface ScanArgs {
  root: string;
  profile: "quick" | "standard";
  formats: ReportFormat[];
  out?: string;
  offline: boolean;
  failOn: Severity;
  minConfidence: Confidence;
  lang: "zh" | "en";
  rulesDir?: string;
  engines?: EngineName[];
  ignoreFile?: string;
  noIgnoreFile: boolean;
  noInlineIgnore: boolean;
  baseline?: string;
  noBaseline: boolean;
  failOnExisting: boolean;
  since?: string;
  diffLines: boolean;
  ci: boolean;
  latestLink: boolean;
  includeTests: boolean;
  includeDev: boolean;
  includePlaceholders: boolean;
  untrusted: boolean;
  typosquatTransitive: boolean;
  allowSensitiveRoot: boolean;
  history?: boolean | string;
  strictEvidence: boolean;
  /** `--verify-secrets`: TruffleHog verifies secrets live (network). */
  verifySecrets: boolean;
  imports: string[];
  sbom?: { format: SbomFormat; file?: string };
  licensePolicy?: string;
  licenseFromInstalled: boolean;
  failOnLicense: boolean;
  sbomIncludeTests: boolean;
  vex: string[];
  noRepoVex: boolean;
  vexMaxAgeDays?: number;
  trivyTerraform: boolean;
}

/** `cyclonedx`, `spdx`, `cyclonedx=<file>` or `spdx=<file>`. */
function parseSbomValue(value: string): { format: SbomFormat; file?: string } {
  const equals = value.indexOf("=");
  const format = (equals >= 0 ? value.slice(0, equals) : value).trim().toLowerCase();
  if (!SBOM_FORMATS.includes(format as SbomFormat)) {
    throw new CliError(`--sbom supports ${SBOM_FORMATS.join("|")}[=<file>], received ${value}`);
  }
  if (equals < 0) return { format: format as SbomFormat };
  const file = value.slice(equals + 1);
  if (!file) throw new CliError("--sbom <format>=<file> needs a file name");
  return { format: format as SbomFormat, file };
}

function parseScanArgs(args: string[]): ScanArgs {
  let root: string | undefined;
  let profile: "quick" | "standard" = "standard";
  let formats: ReportFormat[] = [...ALL_FORMATS];
  let out: string | undefined;
  let offline = false;
  let failOn: Severity = "high";
  let minConfidence: Confidence = "medium";
  let lang: "zh" | "en" = "en";
  let rulesDir: string | undefined;
  let engines: EngineName[] | undefined;
  let ignoreFile: string | undefined;
  let noIgnoreFile = false;
  let noInlineIgnore = false;
  let baseline: string | undefined;
  let noBaseline = false;
  let failOnExisting = false;
  let since: string | undefined;
  let diffLines = false;
  let ci = false;
  let latestLink = false;
  let includeTests = false;
  let includeDev = false;
  let includePlaceholders = false;
  let untrusted = false;
  let typosquatTransitive = false;
  let allowSensitive = false;
  let history: boolean | string | undefined;
  let strictEvidence = false;
  let trivyTerraform = false;
  let verifySecrets = false;
  const imports: string[] = [];
  let sbom: { format: SbomFormat; file?: string } | undefined;
  let licensePolicy: string | undefined;
  let licenseFromInstalled = false;
  let failOnLicense = false;
  let sbomIncludeTests = false;
  const vex: string[] = [];
  let noRepoVex = false;
  let vexMaxAgeDays: number | undefined;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (arg === "--profile") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (value !== "quick" && value !== "standard") {
        throw new CliError(`--profile supports quick|standard, received ${value}`);
      }
      profile = value;
    } else if (arg === "--format") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const parsed = value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      if (parsed.length === 0) throw new CliError("--format cannot be empty");
      for (const format of parsed) {
        if (!ALL_FORMATS.includes(format as ReportFormat)) {
          throw new CliError(`unknown --format: ${format}`);
        }
      }
      formats = [...new Set(parsed)] as ReportFormat[];
    } else if (arg === "--out") {
      out = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--offline") {
      offline = true;
    } else if (arg === "--fail-on") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!SEVERITIES.includes(value as Severity)) {
        throw new CliError(`--fail-on supports ${SEVERITIES.join("|")}`);
      }
      failOn = value as Severity;
    } else if (arg === "--min-confidence") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!CONFIDENCES.includes(value as Confidence)) {
        throw new CliError(`--min-confidence supports ${CONFIDENCES.join("|")}`);
      }
      minConfidence = value as Confidence;
    } else if (arg === "--lang") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (value !== "zh" && value !== "en") {
        throw new CliError("--lang supports en|zh");
      }
      lang = value;
    } else if (arg === "--rules") {
      rulesDir = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--no-external") {
      engines = ["builtin"];
    } else if (arg === "--engines") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const parsed = value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      if (parsed.length === 0) throw new CliError("--engines cannot be empty");
      for (const engine of parsed) {
        if (!ALL_ENGINES.includes(engine as EngineName)) {
          throw new CliError(
            `--engines supports ${ALL_ENGINES.join("|")}, received ${engine}`,
          );
        }
      }
      engines = [...new Set(parsed)] as EngineName[];
    } else if (arg === "--ignore-file") {
      ignoreFile = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--no-ignore-file") {
      noIgnoreFile = true;
    } else if (arg === "--no-inline-ignore") {
      noInlineIgnore = true;
    } else if (arg === "--baseline") {
      baseline = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--no-baseline") {
      noBaseline = true;
    } else if (arg === "--fail-on-existing") {
      failOnExisting = true;
    } else if (arg === "--since") {
      since = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--diff-lines") {
      diffLines = true;
    } else if (arg === "--ci") {
      ci = true;
    } else if (arg === "--latest-link") {
      latestLink = true;
    } else if (arg === "--include-tests") {
      includeTests = true;
    } else if (arg === "--include-dev") {
      includeDev = true;
    } else if (arg === "--include-placeholders") {
      includePlaceholders = true;
    } else if (arg === "--untrusted") {
      untrusted = true;
    } else if (arg === "--typosquat-transitive") {
      typosquatTransitive = true;
    } else if (arg === "--allow-sensitive-root") {
      allowSensitive = true;
    } else if (arg === "--history") {
      // Only `--history=<range>` takes a range: a bare `--history` never
      // consumes the next argument (the target path).
      history = true;
    } else if (arg.startsWith("--history=")) {
      // Validated by scanProject before anything is written (exit code 2).
      history = arg.slice("--history=".length);
    } else if (arg === "--strict-evidence") {
      strictEvidence = true;
    } else if (arg === "--trivy-terraform") {
      trivyTerraform = true;
    } else if (arg === "--verify-secrets") {
      verifySecrets = true;
    } else if (arg === "--import") {
      imports.push(takeValue(args, index + 1, arg));
      index += 1;
    } else if (arg === "--sbom") {
      sbom = parseSbomValue(takeValue(args, index + 1, arg));
      index += 1;
    } else if (arg.startsWith("--sbom=")) {
      sbom = parseSbomValue(arg.slice("--sbom=".length));
    } else if (arg === "--license-policy") {
      licensePolicy = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--license-from-installed") {
      licenseFromInstalled = true;
    } else if (arg === "--fail-on-license") {
      failOnLicense = true;
    } else if (arg === "--sbom-include-tests") {
      sbomIncludeTests = true;
    } else if (arg === "--vex") {
      // Relative to the working directory, like every path typed at a shell.
      vex.push(path.resolve(takeValue(args, index + 1, arg)));
      index += 1;
    } else if (arg === "--no-repo-vex") {
      noRepoVex = true;
    } else if (arg === "--vex-max-age") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!/^\d{1,5}$/.test(value)) throw new CliError("--vex-max-age takes a number of days (0-99999)");
      vexMaxAgeDays = Number(value);
    } else if (arg.startsWith("-")) {
      throw new CliError(`unknown argument: ${arg}`);
    } else if (!root) {
      root = arg;
    } else {
      throw new CliError(`unexpected positional argument: ${arg}`);
    }
  }

  if (!root) throw new CliError("scan requires a target path");
  if (trivyTerraform && (offline || untrusted || profile === "quick")) {
    throw new CliError(
      "--trivy-terraform cannot be combined with --offline, --profile quick or --untrusted: Trivy's Terraform scanner downloads remote modules",
    );
  }
  if (diffLines && since === undefined) {
    throw new CliError("--diff-lines requires --since <git-ref>");
  }
  if (verifySecrets) {
    const refusal = verifySecretsRefusal({ offline: offline || profile === "quick", untrusted });
    if (refusal) throw new CliError(refusal);
  }
  return {
    root,
    profile,
    formats,
    out,
    offline,
    failOn,
    minConfidence,
    lang,
    rulesDir,
    engines,
    ignoreFile,
    noIgnoreFile,
    noInlineIgnore,
    baseline,
    noBaseline,
    failOnExisting,
    since,
    diffLines,
    ci,
    latestLink,
    includeTests,
    includeDev,
    includePlaceholders,
    untrusted,
    typosquatTransitive,
    allowSensitiveRoot: allowSensitive,
    ...(history !== undefined ? { history } : {}),
    strictEvidence,
    imports,
    ...(sbom ? { sbom } : {}),
    ...(licensePolicy !== undefined ? { licensePolicy } : {}),
    licenseFromInstalled,
    failOnLicense,
    sbomIncludeTests,
    vex,
    noRepoVex,
    ...(vexMaxAgeDays !== undefined ? { vexMaxAgeDays } : {}),
    trivyTerraform,
    verifySecrets,
  };
}

/** `WARNING:` lines for operator files applied under --untrusted. */
function operatorFileLines(run: Record<string, unknown>): string[] {
  const args = (run.args ?? {}) as { operatorIgnoreFile?: unknown; operatorBaseline?: unknown };
  const lines: string[] = [];
  if (typeof args.operatorIgnoreFile === "string") {
    lines.push(`WARNING: --untrusted, but the ignore file given with --ignore-file was applied: ${args.operatorIgnoreFile}`);
  }
  if (typeof args.operatorBaseline === "string") {
    lines.push(`WARNING: --untrusted, but the baseline given with --baseline was applied: ${args.operatorBaseline}`);
  }
  const operatorVex = (args as { operatorVex?: unknown }).operatorVex;
  if (Array.isArray(operatorVex)) {
    for (const file of operatorVex) {
      if (typeof file === "string") lines.push(`WARNING: --untrusted, but the VEX file given with --vex was applied: ${file}`);
    }
  }
  return lines;
}

async function runScan(args: string[]): Promise<number> {
  const parsed = parseScanArgs(args);
  // A human at a shell may audit a credential directory on purpose.
  if (parsed.allowSensitiveRoot) allowSensitiveRoot(parsed.root);
  // Every use says plainly what verification does.
  if (parsed.verifySecrets) process.stderr.write(`NOTICE: ${VERIFY_SECRETS_NOTICE}\n`);
  const progress = scanProgressLine(!parsed.ci);
  const result = await scanProject({
    onProgress: progress.update,
    root: parsed.root,
    profile: parsed.profile,
    formats: parsed.formats,
    out: parsed.out,
    offline: parsed.offline,
    failOn: parsed.failOn,
    minConfidence: parsed.minConfidence,
    lang: parsed.lang,
    rulesDir: parsed.rulesDir,
    engines: parsed.engines,
    ignoreFile: parsed.ignoreFile,
    noIgnoreFile: parsed.noIgnoreFile,
    noInlineIgnore: parsed.noInlineIgnore,
    baseline: parsed.baseline,
    noBaseline: parsed.noBaseline,
    failOnExisting: parsed.failOnExisting,
    since: parsed.since,
    diffLines: parsed.diffLines,
    latestLink: parsed.latestLink,
    includeTests: parsed.includeTests,
    includeDev: parsed.includeDev,
    includePlaceholders: parsed.includePlaceholders,
    untrusted: parsed.untrusted,
    ...(parsed.typosquatTransitive ? { typosquatTransitive: true } : {}),
    ...(parsed.history !== undefined ? { history: parsed.history } : {}),
    ...(parsed.imports.length > 0 ? { imports: parsed.imports } : {}),
    ...(parsed.sbom ? { sbom: parsed.sbom.format } : {}),
    ...(parsed.licensePolicy !== undefined ? { licensePolicy: parsed.licensePolicy } : {}),
    ...(parsed.licenseFromInstalled ? { licenseFromInstalled: true } : {}),
    ...(parsed.failOnLicense ? { failOnLicense: true } : {}),
    ...(parsed.sbomIncludeTests ? { sbomIncludeTests: true } : {}),
    ...(parsed.vex.length > 0 ? { vex: parsed.vex } : {}),
    ...(parsed.noRepoVex ? { noRepoVex: true } : {}),
    ...(parsed.vexMaxAgeDays !== undefined ? { vexMaxAgeDays: parsed.vexMaxAgeDays } : {}),
    ...(parsed.trivyTerraform ? { trivyTerraform: true } : {}),
    ...(parsed.verifySecrets ? { verifySecrets: true } : {}),
  }).finally(() => progress.done());
  // `--sbom <format>=<file>`: a copy of the run's SBOM at the path named.
  if (parsed.sbom?.file) {
    const text = fs.readFileSync(path.join(result.runDir, SBOM_RUN_FILE[parsed.sbom.format]), "utf8");
    writeFileAtomicNoFollow(path.resolve(parsed.sbom.file), text);
  }
  // Every later verdict of this run needs structured evidence.
  if (parsed.strictEvidence) initRunVerdicts(result.runDir, result.runId, { strictEvidence: true });

  const run = result.run as {
    baseline?: { path: string; entries: number; new: number; existing: number; fixed: number };
    scope?: { since: string; changedFiles: number; diffLines?: boolean; diffLinesFiltered?: number };
  };
  const baseline = run.baseline;
  const scope = run.scope;

  // One counting model for every number printed below and for the exit
  // code: the summary of the run, computed with the policy recorded in
  // run.json (the same one report.md, results.sarif and findings.json use).
  const summary = result.summary;
  const countOptions = countOptionsOf(runPolicy(result.run));

  if (parsed.ci) {
    // CI mode: no colour, no progress lines, compact summary at the end.
    const annotations = renderAnnotations(result.findings, countOptions);
    for (const line of annotations) process.stdout.write(`${line}\n`);
    const warningAnnotations = renderWarningAnnotations(result.warnings);
    for (const line of warningAnnotations) process.stdout.write(`${line}\n`);
    // Only the files this run wrote (`--format` can leave some out).
    const reportPaths = ["report.md", "report.html", "results.sarif", "findings.json"]
      .map((name) => path.join(result.runDir, name))
      .filter((file) => fs.existsSync(file));
    const stepSummaryText = renderStepSummaryMarkdown({
      summary,
      ...(baseline
        ? { baseline: { new: baseline.new, existing: baseline.existing, fixed: baseline.fixed } }
        : {}),
      ...(scope ? { scope } : {}),
      reportPaths,
      warnings: result.warnings,
    });
    process.stdout.write(stepSummaryText);
    const stepSummary = process.env.GITHUB_STEP_SUMMARY;
    if (stepSummary) {
      try {
        // Never through a symbolic link at that path.
        appendFileNoFollow(stepSummary, stepSummaryText);
      } catch {
        // A read-only or missing step-summary path must not fail the run.
      }
    }
  } else {
    process.stdout.write(
      [
        `code-audit scan completed: ${result.runId}`,
        `Files: ${result.coverage.stats.scannedFiles} scanned${
          (result.coverage.stats.partialFiles ?? 0) > 0
            ? ` (${result.coverage.stats.partialFiles} partially: generated lockfiles, dependencies and high-confidence secrets only)`
            : ""
        } / ${result.coverage.stats.skippedFiles} skipped, LOC ${result.coverage.stats.loc}`,
        `Rules: ${result.coverage.rulesCount}`,
        ...(result.coverage.history
          ? [
              `Git history: ${result.coverage.history.status} (${result.coverage.history.range ?? "all refs"}): ${result.coverage.history.detail}`,
              ...(result.coverage.history.status === "failed" || result.coverage.history.status === "partial"
                ? [
                    `WARNING: the git history scan is ${result.coverage.history.status} (${result.coverage.history.detail}); secrets in the history may be missing from this result`,
                  ]
                : []),
            ]
          : []),
        ...renderRunScopeText({ baseline, scope }),
        // --untrusted with an operator's ignore file or baseline: always named.
        ...operatorFileLines(result.run),
        // Headline, low-confidence candidates, hotspots, suppressed (never
        // hidden) and the line that explains the exit code.
        ...renderSummaryText(summary),
        // --fail-on-license without a policy, or with an incomplete
        // dependency inventory: said where a CI reader looks.
        ...result.warnings
          .filter((warning) => warning.startsWith("--fail-on-license:"))
          .map((warning) => `WARNING: ${warning}`),
        ...(parsed.sbom
          ? [
              `SBOM: ${path.join(result.runDir, SBOM_RUN_FILE[parsed.sbom.format])}${
                parsed.sbom.file ? ` (copy: ${path.resolve(parsed.sbom.file)})` : ""
              }`,
            ]
          : []),
        `Duration: ${result.durationMs} ms`,
        ...reportLocationLines(result.runDir),
        // Last line, as before: scripts read the run directory from it.
        `Report directory: ${result.runDir}`,
        "",
      ].join("\n"),
    );
    for (const warning of terminalWarnings(result.warnings)) {
      process.stderr.write(`warning: ${warning}\n`);
    }
  }

  // Active, severity >= --fail-on, confidence >= --min-confidence, and new
  // when a baseline is active: the number every report prints.
  return summary.exitCode.code;
}

/** `code-audit sbom <path> [--format cyclonedx|spdx] [--output <file>]`. */
function runSbom(args: string[]): number {
  let root: string | undefined;
  let format: SbomFormat = "cyclonedx";
  let output: string | undefined;
  let licenseFromInstalled = false;
  let allowSensitive = false;
  let includeTests = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--format") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!SBOM_FORMATS.includes(value as SbomFormat)) {
        throw new CliError(`sbom --format supports ${SBOM_FORMATS.join("|")}, received ${value}`);
      }
      format = value as SbomFormat;
    } else if (arg === "--output" || arg === "-o") {
      output = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--license-from-installed") {
      licenseFromInstalled = true;
    } else if (arg === "--sbom-include-tests" || arg === "--include-tests") {
      includeTests = true;
    } else if (arg === "--allow-sensitive-root") {
      allowSensitive = true;
    } else if (arg.startsWith("-")) {
      throw new CliError(`unknown argument: ${arg}`);
    } else if (!root) {
      root = arg;
    } else {
      throw new CliError(`unexpected positional argument: ${arg}`);
    }
  }
  if (!root) throw new CliError("sbom requires a target path");
  if (allowSensitive) allowSensitiveRoot(root);
  const result = generateSbom({ root, format, licenseFromInstalled, includeTests });
  // Files that gave nothing (parse failures, unsupported content) first:
  // they are why an SBOM can be short.
  const important = (warning: string): boolean =>
    /parse failed|could not be parsed|no dependencies were read|cannot read|no matching lockfile/.test(warning);
  const ordered = [...result.warnings.filter(important), ...result.warnings.filter((warning) => !important(warning))];
  if (!result.summary.complete) {
    process.stderr.write(
      `WARNING: the SBOM is incomplete: ${result.summary.incomplete.length} dependency file(s) missing or partly read (listed in metadata properties code-audit:incomplete)\n`,
    );
  }
  for (const warning of ordered.slice(0, 20)) {
    process.stderr.write(`warning: ${singleLine(warning)}\n`);
  }
  if (result.warnings.length > 20) {
    process.stderr.write(`warning: ${result.warnings.length - 20} more warnings\n`);
  }
  if (output) {
    const written = writeFileAtomicNoFollow(path.resolve(output), result.text);
    process.stderr.write(
      `code-audit sbom: ${result.summary.components} packages (${result.summary.licenses.declared} with a license) written to ${written}\n`,
    );
  } else {
    process.stdout.write(result.text);
  }
  return 0;
}

function singleLine(value: string): string {
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 500);
}

/** `code-audit import <sarif-file>... [--into <run>]`. */
async function runImport(args: string[]): Promise<number> {
  const files: string[] = [];
  let into: string | undefined;
  let root: string | undefined;
  let toolName: string | undefined;
  let rulesDir: string | undefined;
  let json = false;
  let allowSensitive = false;
  let maxSarifBytes: number | undefined;
  // New-run options only.
  const newRunFlags: string[] = [];
  let out: string | undefined;
  let formats: ReportFormat[] = [...ALL_FORMATS];
  let failOn: Severity = "high";
  let minConfidence: Confidence = "medium";
  let lang: "zh" | "en" = "en";
  let untrusted = false;
  let noBaseline = false;
  let noIgnoreFile = false;
  let includeTests = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--into") {
      into = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--root") {
      root = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--tool-name") {
      toolName = takeValue(args, index + 1, arg);
      index += 1;
      if (!/[A-Za-z0-9]/.test(toolName)) throw new CliError("--tool-name needs at least one letter or digit");
    } else if (arg === "--rules") {
      rulesDir = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--max-sarif-mib") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const mib = Number(value);
      if (!Number.isSafeInteger(mib) || mib < 1 || mib > 1024) {
        throw new CliError("--max-sarif-mib takes a whole number of MiB from 1 to 1024");
      }
      maxSarifBytes = mib * 1024 * 1024;
    } else if (arg === "--allow-sensitive-root") {
      allowSensitive = true;
    } else if (arg === "--out") {
      newRunFlags.push(arg);
      out = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--format") {
      newRunFlags.push(arg);
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const parsed = value.split(",").map((item) => item.trim()).filter(Boolean);
      if (parsed.length === 0) throw new CliError("--format cannot be empty");
      for (const format of parsed) {
        if (!ALL_FORMATS.includes(format as ReportFormat)) throw new CliError(`unknown --format: ${format}`);
      }
      formats = [...new Set(parsed)] as ReportFormat[];
    } else if (arg === "--fail-on") {
      newRunFlags.push(arg);
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!SEVERITIES.includes(value as Severity)) throw new CliError(`--fail-on supports ${SEVERITIES.join("|")}`);
      failOn = value as Severity;
    } else if (arg === "--min-confidence") {
      newRunFlags.push(arg);
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!CONFIDENCES.includes(value as Confidence)) {
        throw new CliError(`--min-confidence supports ${CONFIDENCES.join("|")}`);
      }
      minConfidence = value as Confidence;
    } else if (arg === "--lang") {
      newRunFlags.push(arg);
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (value !== "zh" && value !== "en") throw new CliError("--lang supports en|zh");
      lang = value;
    } else if (arg === "--untrusted") {
      newRunFlags.push(arg);
      untrusted = true;
    } else if (arg === "--no-baseline") {
      newRunFlags.push(arg);
      noBaseline = true;
    } else if (arg === "--no-ignore-file") {
      newRunFlags.push(arg);
      noIgnoreFile = true;
    } else if (arg === "--include-tests") {
      newRunFlags.push(arg);
      includeTests = true;
    } else if (arg.startsWith("-")) {
      throw new CliError(`unknown argument: ${arg}`);
    } else {
      files.push(arg);
    }
  }
  if (files.length === 0) throw new CliError("import requires at least one SARIF file");
  if (allowSensitive && root !== undefined) allowSensitiveRoot(root);

  if (into !== undefined) {
    if (newRunFlags.length > 0) {
      throw new CliError(
        `${[...new Set(newRunFlags)].join(", ")} only apply when import writes a new run (without --into); the stored run keeps its own settings`,
      );
    }
    const result = importIntoRun(into, files, {
      ...(root !== undefined ? { root } : {}),
      ...(rulesDir !== undefined ? { rulesDir } : {}),
      ...(allowSensitive ? { allowSensitiveRoot: true } : {}),
      ...(toolName !== undefined ? { toolName } : {}),
      ...(maxSarifBytes !== undefined ? { maxTotalBytes: maxSarifBytes } : {}),
    });
    if (json) {
      process.stdout.write(
        `${JSON.stringify(
          {
            runId: result.runId,
            runDir: result.runDir,
            engines: result.engines,
            added: result.added.map((finding) => ({
              id: finding.id,
              ruleId: finding.ruleId,
              severity: finding.severity,
              confidence: finding.confidence,
              status: finding.status,
              file: finding.file,
              startLine: finding.startLine,
              fingerprint: finding.fingerprint,
            })),
            merged: result.merged,
            alreadyPresent: result.alreadyPresent,
            sources: result.sources,
            warnings: result.warnings,
            refreshed: result.refreshed,
            notices: result.notices,
          },
          null,
          2,
        )}\n`,
      );
    } else {
      process.stdout.write(
        [
          `code-audit import into ${result.runId}: ${result.added.length} new finding(s), ${result.merged} merged into existing findings, ${result.alreadyPresent} already in the run`,
          `Engines: ${result.engines.join(", ") || "none"}`,
          `Run directory: ${result.runDir}`,
          "",
        ].join("\n"),
      );
      for (const line of [...result.notices, ...result.warnings].slice(0, 20)) {
        process.stderr.write(`warning: ${line}\n`);
      }
    }
    return 0;
  }

  const result = await scanProject({
    root: root ?? ".",
    engines: [],
    offline: true,
    imports: files,
    ...(toolName !== undefined ? { importToolName: toolName } : {}),
    ...(maxSarifBytes !== undefined ? { importMaxTotalBytes: maxSarifBytes } : {}),
    formats,
    ...(out !== undefined ? { out } : {}),
    failOn,
    minConfidence,
    lang,
    ...(rulesDir !== undefined ? { rulesDir } : {}),
    untrusted,
    noBaseline,
    noIgnoreFile,
    includeTests,
  });
  const summary = result.summary;
  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          runId: result.runId,
          runDir: result.runDir,
          engines: (result.run.args as { engines?: unknown } | undefined)?.engines,
          imports: (result.run.args as { imports?: unknown } | undefined)?.imports,
          findings: result.findings.length,
          exitCode: summary.exitCode,
          warnings: result.warnings,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    process.stdout.write(
      [
        `code-audit import completed: ${result.runId}`,
        `Engines: ${((result.run.args as { engines?: unknown[] }).engines ?? []).join(", ")}`,
        ...renderSummaryText(summary),
        `Report directory: ${result.runDir}`,
        "",
      ].join("\n"),
    );
    for (const warning of result.warnings.slice(0, 20)) process.stderr.write(`warning: ${warning}\n`);
    if (result.warnings.length > 20) {
      process.stderr.write(`warning: ${result.warnings.length - 20} more warnings; see run.json\n`);
    }
  }
  return summary.exitCode.code;
}

function parseEngineList(value: string): EngineName[] {
  const parsed = value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  if (parsed.length === 0) throw new CliError("--engines cannot be empty");
  for (const engine of parsed) {
    if (!ALL_ENGINES.includes(engine as EngineName)) {
      throw new CliError(`--engines supports ${ALL_ENGINES.join("|")}, received ${engine}`);
    }
  }
  return [...new Set(parsed)] as EngineName[];
}

async function runSkill(args: string[]): Promise<number> {
  let target: string | undefined;
  let recursive = false;
  let formats: ReportFormat[] = [...ALL_FORMATS];
  let out: string | undefined;
  let offline = false;
  let engines: EngineName[] | undefined;
  let rulesDir: string | undefined;
  let lang: "en" | "zh" = "en";
  let asJson = false;
  let allowSensitive = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--recursive") {
      recursive = true;
    } else if (arg === "--format") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const parsed = value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      if (parsed.length === 0) throw new CliError("--format cannot be empty");
      for (const format of parsed) {
        if (!ALL_FORMATS.includes(format as ReportFormat)) {
          throw new CliError(`unknown --format: ${format}`);
        }
      }
      formats = [...new Set(parsed)] as ReportFormat[];
    } else if (arg === "--out") {
      out = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--offline") {
      offline = true;
    } else if (arg === "--engines") {
      engines = parseEngineList(takeValue(args, index + 1, arg));
      index += 1;
    } else if (arg === "--no-external") {
      engines = ["builtin"];
    } else if (arg === "--rules") {
      rulesDir = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--lang") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (value !== "zh" && value !== "en") throw new CliError("--lang supports en|zh");
      lang = value;
    } else if (arg === "--json") {
      asJson = true;
    } else if (arg === "--allow-sensitive-root") {
      allowSensitive = true;
    } else if (arg === "--untrusted") {
      // Always on for skill scans; accepted for symmetry with scan.
    } else if (arg.startsWith("-")) {
      throw new CliError(`skill unknown argument: ${arg}`);
    } else if (target === undefined) {
      target = arg;
    } else {
      throw new CliError(`skill unexpected positional argument: ${arg}`);
    }
  }
  if (target === undefined) throw new CliError("skill requires a target");
  if (allowSensitive) allowSensitiveRoot(target);
  // Ctrl-C during a scan of an unpacked or cloned copy: remove the copy.
  const onSignal = (signal: NodeJS.Signals): void => {
    cleanupSkillTempDirs();
    process.exit(signal === "SIGINT" ? 130 : 143);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  try {
    const result = await scanSkill({
      target,
      recursive,
      formats,
      offline,
      lang,
      ...(out !== undefined ? { out } : {}),
      ...(engines ? { engines } : {}),
      ...(rulesDir ? { rulesDir } : {}),
    });
    process.stdout.write(
      asJson ? `${JSON.stringify(result.document, null, 2)}\n` : renderSkillText(result.document),
    );
    return result.document.summary.exitCode;
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
  }
}

async function runBaselineCommand(args: string[]): Promise<number> {
  let ref = "";
  let output: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (arg === "--output") {
      output = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg.startsWith("-")) {
      throw new CliError(`baseline unknown argument: ${arg}`);
    } else if (!ref) {
      ref = arg;
    } else {
      throw new CliError(`baseline unexpected positional argument: ${arg}`);
    }
  }
  if (!ref) throw new CliError("baseline requires a run id or run directory");

  const { effectiveFindings, loadRun, resolveBaselineOutput, writeBaselineFile } =
    await import("@s2stech/code-audit-core");
  const loaded = loadRun(ref);
  for (const notice of loaded.notices) process.stderr.write(`warning: ${notice}\n`);
  // Every finding of the run that is not suppressed, including those a
  // reviewer marked false positive: verdicts stay with their run, and the
  // baseline is what carries the decision to the next scan.
  const baseline = buildBaseline(
    effectiveFindings(loaded),
    new Date().toISOString(),
    `code-audit ${TOOL_VERSION}`,
    { includeFalsePositives: true },
  );
  // The default destination is the root derived from where the run directory
  // is (`<root>/.audit/<run-id>`), never a root named inside the run. Throws
  // (exit 2) when there is none and no --output was given.
  const derivedRoot = loaded.rootSource === "location" ? loaded.root : undefined;
  const target = resolveBaselineOutput({ runDir: loaded.runDir, root: derivedRoot, output });
  const written = writeBaselineFile(
    target,
    baseline,
    output === undefined || output === "" ? derivedRoot : undefined,
  );
  process.stdout.write(`Run directory: ${loaded.runDir}\n`);
  process.stdout.write(
    `baseline written to ${written} (${baseline.entries.length} entries)\n`,
  );
  return 0;
}

/**
 * `code-audit upload`: the one command that sends results of a scan to an
 * address the user names. See packages/core/src/upload.ts.
 */
async function runUploadCommand(args: string[]): Promise<number> {
  let ref = "";
  let to: string | undefined;
  let commit: string | undefined;
  let branch: string | undefined;
  let root: string | undefined;
  let dryRun = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--to") {
      to = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--commit") {
      commit = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--branch") {
      branch = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--root") {
      root = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--token" || arg.startsWith("--token=")) {
      // On a command line it would be in the process list and in CI logs.
      throw new Error("upload does not take the token as an argument: set CODE_AUDIT_UPLOAD_TOKEN");
    } else if (arg.startsWith("-")) {
      throw new Error(`upload unknown argument: ${arg.slice(0, 40)}`);
    } else if (!ref) {
      ref = arg;
    } else {
      throw new Error("upload unexpected positional argument (one run id or run directory)");
    }
  }
  // Plain errors (exit code 2, one line): the usage text of every command
  // would bury the message in a CI log.
  if (!ref) throw new Error("upload requires a run id or run directory");
  if (to === undefined && !dryRun) throw new Error("upload requires --to <url> (or --dry-run)");

  const core = await import("@s2stech/code-audit-core");
  let url: URL | undefined;
  let token: string | undefined;
  try {
    if (to !== undefined) url = core.parseUploadUrl(to);
    if (!dryRun) token = core.uploadToken(process.env);
  } catch (error) {
    if (error instanceof core.UploadUsageError) throw new Error(`upload: ${error.message}`);
    throw error;
  }
  // `<out>/latest` of `scan --latest-link`: the run it is a copy of.
  const loaded = core.loadRun(core.resolveLatestRunDir(ref) ?? ref, root !== undefined ? { root } : {});
  for (const notice of loaded.notices) process.stderr.write(`warning: ${notice}\n`);
  if (!Array.isArray(loaded.coverage.engines)) {
    process.stderr.write(
      "warning: upload: coverage.json of this run is missing or not valid: the engines and their failures are not in the report\n",
    );
  }
  const { payload } = core.buildUploadPayload(
    {
      runId: loaded.runId,
      run: loaded.run,
      findings: core.effectiveFindings(loaded),
      hotspots: core.effectiveHotspots(loaded),
      coverage: loaded.coverage,
    },
    core.uploadContext({ ...(commit !== undefined ? { commit } : {}), ...(branch !== undefined ? { branch } : {}) }, process.env),
  );
  if (dryRun) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }
  // Where it goes, without the query string (it may hold an id).
  const destination = `${(url as URL).origin}${(url as URL).pathname}`;
  const outcome = await core.sendUpload(payload, { url: url as URL, token: token as string });
  const sent = `run ${payload.run.runId}: ${payload.findings.length} finding(s)${payload.truncated ? " (list truncated)" : ""}`;
  switch (outcome.kind) {
    case "stored":
      process.stdout.write(`upload: ${sent} sent to ${destination}\n`);
      return 0;
    case "accepted":
      process.stdout.write(
        `upload: ${sent} received by ${destination} but not stored${outcome.reason ? `: ${outcome.reason}` : " (the service gave no reason)"}\n`,
      );
      return 0;
    case "unsupported-schema":
      process.stderr.write(
        `warning: upload: ${destination} does not accept schemaVersion ${payload.schemaVersion} of code-audit ${TOOL_VERSION} (unsupported_schema); update code-audit or the monitoring service so that both use the same version. Nothing was stored.\n`,
      );
      return 0;
    case "rejected":
      process.stderr.write(
        `warning: upload: ${destination} refused the upload (HTTP ${outcome.status}${outcome.reason ? `, ${outcome.reason}` : ""}); it was not sent again. Nothing was stored.\n`,
      );
      return 0;
    default:
      process.stderr.write(
        `warning: upload: ${destination} could not be reached after ${outcome.attempts} attempts (${outcome.reason}). Nothing was stored; the scan result is not affected.\n`,
      );
      return 0;
  }
}

async function runDoctor(args: string[]): Promise<number> {
  let asJson = false;
  let projectArg: string | undefined;
  const unknown: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--json") {
      asJson = true;
    } else if (arg === "--project") {
      projectArg = takeValue(args, index + 1, arg);
      index += 1;
    } else {
      unknown.push(arg);
    }
  }
  if (unknown.length > 0) throw new CliError(`doctor unknown arguments: ${unknown.join(" ")}`);

  const mcpPath = resolveCommand(DEFAULT_MCP_COMMAND) ?? null;
  const mcp = {
    command: DEFAULT_MCP_COMMAND,
    onPath: mcpPath !== null,
    path: mcpPath,
    bundled: bundledMcpCommand(),
    bundledExists: fs.existsSync(bundledMcpCommand()),
  };
  const project: ProjectInstallStatus | undefined =
    projectArg === undefined ? undefined : inspectInstall(projectArg);

  const major = Number(process.versions.node.split(".")[0] ?? 0);
  const nodeOk = major >= 22;

  let rulesCount = 0;
  let hotspotRules = 0;
  let rulesDir = defaultRulesDir();
  let rulesError: string | undefined;
  try {
    const ruleSet = loadRules(rulesDir);
    rulesCount = ruleSet.rules.length;
    hotspotRules = ruleSet.rules.filter((rule) => rule.kind === "hotspot").length;
    rulesDir = ruleSet.rulesDir;
  } catch (error) {
    rulesError = error instanceof Error ? error.message : String(error);
  }

  const opengrepRulesDir = defaultOpengrepRulesDir();
  let opengrepCount = 0;
  let opengrepError: string | undefined;
  try {
    opengrepCount = loadOpengrepRules(opengrepRulesDir).rules.length;
  } catch (error) {
    opengrepError = error instanceof Error ? error.message : String(error);
  }

  const discovered = await discoverTools();
  const externalTools = TOOL_META.map((meta) => {
    const info = discovered[meta.name as keyof typeof discovered];
    return {
      name: meta.name,
      found: Boolean(info),
      path: info?.path ?? null,
      version: info?.version ?? null,
      url: meta.url,
      install: meta.install,
    };
  });

  const sastAvailable = externalTools.some(
    (tool) => (tool.name === "opengrep" || tool.name === "semgrep") && tool.found,
  );
  const osvAvailable = externalTools.some(
    (tool) => tool.name === "osv-scanner" && tool.found,
  );
  const gitleaksAvailable = externalTools.some(
    (tool) => tool.name === "gitleaks" && tool.found,
  );
  const trivyAvailable = externalTools.some(
    (tool) => tool.name === "trivy" && tool.found,
  );
  const trufflehogAvailable = externalTools.some(
    (tool) => tool.name === "trufflehog" && tool.found,
  );
  const tier1 = [
    ...(sastAvailable ? ["opengrep/semgrep"] : []),
    ...(osvAvailable ? ["osv-scanner"] : []),
    ...(gitleaksAvailable ? ["gitleaks"] : []),
    ...(trivyAvailable ? ["trivy"] : []),
    ...(trufflehogAvailable ? ["trufflehog"] : []),
  ];
  const tier = {
    active: tier1.length > 0 ? "Tier 0 + Tier 1" : "Tier 0 only",
    tier0: "builtin-rules, builtin-secrets, builtin-osv",
    tier1,
  };

  const report = {
    node: {
      version: process.versions.node,
      ok: nodeOk,
      required: ">=22",
    },
    rules: {
      dir: rulesDir,
      count: rulesCount,
      findingRules: rulesCount - hotspotRules,
      hotspotRules,
      opengrepDir: opengrepRulesDir,
      opengrepCount,
      error: rulesError ?? null,
      opengrepError: opengrepError ?? null,
    },
    externalTools,
    tier,
    mcp,
    ...(project ? { project } : {}),
  };

  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return nodeOk ? 0 : 1;
  }

  process.stdout.write(`code-audit doctor (${TOOL_VERSION})\n`);
  process.stdout.write(
    `Node.js: ${process.versions.node} ${nodeOk ? "OK" : "requires >=22"}\n`,
  );
  process.stdout.write(
    `Rules: ${rulesCount} built-in: ${rulesCount - hotspotRules} finding, ${hotspotRules} hotspot (${rulesDir})${rulesError ? ` error: ${rulesError}` : ""}\n`,
  );
  process.stdout.write(
    `Opengrep rules: ${opengrepCount} (${opengrepRulesDir})${opengrepError ? ` error: ${opengrepError}` : ""}\n`,
  );
  process.stdout.write(`Active tier: ${tier.active}\n`);
  process.stdout.write("External tools (detection only, not invoked):\n");
  for (const tool of externalTools) {
    if (tool.found) {
      process.stdout.write(
        `  ${tool.name.padEnd(14)} found  ${tool.path ?? ""}${tool.version ? ` (${tool.version})` : ""}\n`,
      );
    } else {
      process.stdout.write(`  ${tool.name.padEnd(14)} missing\n`);
      process.stdout.write(
        `    ${tool.url} — ${tool.install}.\n`,
      );
    }
  }
  process.stdout.write(
    mcp.onPath
      ? `MCP server: ${mcp.command} found on PATH (${mcp.path ?? ""})\n`
      : [
          `MCP server: ${mcp.command} NOT found on PATH`,
          `  Host configs that use the bare command will fail to start it. Add ${path.dirname(mcp.bundled)} to PATH,`,
          "  or re-run `code-audit install` with --absolute or --mcp-command <path>.",
          ...(mcp.bundledExists || monorepoRootDir() === undefined
            ? []
            : [`  ${mcp.bundled} is missing; run \`pnpm build && pnpm run link:local\`.`]),
          "",
        ].join("\n"),
  );
  process.stdout.write(
    "  (checked with this shell's PATH; a GUI-launched host may see a shorter one)\n",
  );
  if (project) {
    process.stdout.write(`Project: ${project.project}\n`);
    if (project.hosts.length === 0) {
      process.stdout.write(
        `  no host adapters installed${project.manifest ? "" : " (no .code-audit/installed.json)"}\n`,
      );
    }
    for (const host of project.hosts) {
      const missing = host.files.filter((file) => !file.present);
      const command =
        host.mcpCommand === null
          ? `no MCP entry found in ${host.configFile ?? "the host config"}`
          : host.mcpCommandResolved
            ? `MCP command ${host.mcpCommand} resolves${
                host.mcpCommandResolved === host.mcpCommand
                  ? ""
                  : ` (${host.mcpCommandResolved})`
              }`
            : `MCP command ${host.mcpCommand} does NOT resolve`;
      process.stdout.write(
        `  ${host.host.padEnd(12)} installed  ${command}${
          missing.length > 0
            ? `; missing files: ${missing.map((file) => file.path).join(", ")}`
            : ""
        }\n`,
      );
    }
  }
  return nodeOk ? 0 : 1;
}

interface InstallArgs {
  host: InstallHost;
  project: string;
  dryRun: boolean;
  uninstall: boolean;
  mcpCommand?: string;
  absolute: boolean;
  force: boolean;
  /** OpenCode: --path-env (true) / --no-path-env (false); default by command. */
  pathEnv?: boolean;
}

function parseInstallArgs(args: string[]): InstallArgs {
  let host: InstallHost | undefined;
  let project = process.cwd();
  let dryRun = false;
  let uninstall = false;
  let absolute = false;
  let force = false;
  let mcpCommand: string | undefined;
  let pathEnv: boolean | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--help" || arg === "-h") {
      process.stdout.write(USAGE);
      process.exit(0);
    } else if (arg === "--host") {
      const value = takeValue(args, index + 1, arg);
      index += 1;
      if (!INSTALL_HOSTS.includes(value as InstallHost)) {
        throw new CliError(
          `--host supports ${INSTALL_HOSTS.join("|")}, received ${value}`,
        );
      }
      host = value as InstallHost;
    } else if (arg === "--project") {
      project = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--mcp-command") {
      mcpCommand = takeValue(args, index + 1, arg);
      index += 1;
    } else if (arg === "--absolute") {
      absolute = true;
    } else if (arg === "--path-env" || arg === "--no-path-env") {
      if (pathEnv !== undefined && pathEnv !== (arg === "--path-env")) {
        throw new CliError("--path-env and --no-path-env are mutually exclusive");
      }
      pathEnv = arg === "--path-env";
    } else if (arg === "--force") {
      force = true;
    } else if (arg === "--uninstall") {
      uninstall = true;
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg.startsWith("-")) {
      throw new CliError(`install unknown argument: ${arg}`);
    } else {
      throw new CliError(`install unexpected positional argument: ${arg}`);
    }
  }
  if (!host) throw new CliError("install requires --host");
  if (absolute && mcpCommand !== undefined) {
    throw new CliError("--absolute and --mcp-command are mutually exclusive");
  }
  if (uninstall && (absolute || mcpCommand !== undefined)) {
    throw new CliError("--uninstall does not accept --absolute or --mcp-command");
  }
  if (uninstall && force) {
    throw new CliError("--uninstall does not accept --force");
  }
  if (pathEnv !== undefined && uninstall) {
    throw new CliError("--uninstall does not accept --path-env or --no-path-env");
  }
  if (pathEnv !== undefined && host !== "opencode") {
    throw new CliError("--path-env and --no-path-env apply to --host opencode only");
  }
  return {
    host,
    project,
    dryRun,
    uninstall,
    absolute,
    force,
    ...(mcpCommand !== undefined ? { mcpCommand } : {}),
    ...(pathEnv !== undefined ? { pathEnv } : {}),
  };
}

const PLANNED_LABEL: Partial<Record<InstallAction["action"], string>> = {
  created: "would create",
  updated: "would update",
  removed: "would remove",
  restored: "would restore",
};

/**
 * One line per planned file. When the plan was refused nothing was written,
 * so the other files are shown as what the command would have done.
 */
function actionLines(actions: InstallAction[], notApplied = false): string[] {
  return actions.map((action) => {
    const label = (notApplied && PLANNED_LABEL[action.action]) || action.action;
    return `  ${label.padEnd(9)} ${action.path}${action.note ? ` (${action.note})` : ""}${action.backup ? ` (backup: ${action.backup})` : ""}`;
  });
}

/** Refusals go to stderr; a refused plan means nothing was written. */
function reportRefusals(refused: InstallAction[], dryRun: boolean): number {
  if (refused.length === 0) return 0;
  for (const action of refused) {
    process.stderr.write(`code-audit: ${action.note ?? action.path}\n`);
  }
  process.stderr.write(
    dryRun
      ? "code-audit: the command would stop here without changing any file.\n"
      : "code-audit: nothing was changed.\n",
  );
  return 2;
}

function runInstall(args: string[]): number {
  const parsed = parseInstallArgs(args);
  if (parsed.uninstall) {
    const result = uninstallAdapter(parsed);
    const blocked = result.refused.length > 0;
    process.stdout.write(
      [
        `code-audit install --uninstall --host ${result.host}${result.dryRun ? " (dry run)" : ""}${blocked ? " (refused, nothing changed)" : ""}`,
        `Project: ${result.project}`,
        ...(result.recorded
          ? []
          : [
              `  no install of ${result.host} is recorded in .code-audit/installed.json`,
            ]),
        ...actionLines(result.actions, blocked && !result.dryRun),
        ...(result.actions.length === 0 ? ["  nothing to remove"] : []),
        ...(result.backups.length > 0
          ? [
              "Backups of your earlier files were left in place:",
              ...result.backups.map((backup) => `  ${backup}`),
            ]
          : []),
        "",
      ].join("\n"),
    );
    return reportRefusals(result.refused, result.dryRun);
  }
  const result = installAdapter(parsed);
  const blocked = result.refused.length > 0;
  process.stdout.write(
    [
      `code-audit install --host ${result.host}${result.dryRun ? " (dry run)" : ""}${blocked ? " (refused, nothing changed)" : ""}`,
      `Project: ${result.project}`,
      ...actionLines(result.actions, blocked && !result.dryRun),
      ...result.commandChanges.map(
        (change) =>
          `MCP command changed in ${change.file}: ${JSON.stringify(change.from)} -> ${JSON.stringify(change.to)}`,
      ),
      `MCP command: ${result.mcpCommand}${
        result.mcpCommandResolved &&
        result.mcpCommandResolved !== result.mcpCommand
          ? ` (${result.mcpCommandResolved})`
          : ""
      }`,
      "",
      ...(blocked
        ? []
        : ["Next steps:", ...result.nextSteps.map((step) => `  ${step}`), ""]),
    ].join("\n"),
  );
  if (blocked) return reportRefusals(result.refused, result.dryRun);
  for (const warning of result.warnings) {
    process.stderr.write(`warning: ${warning}\n`);
  }
  return 0;
}

async function main(): Promise<void> {
  // `code-audit ... | head`: the reader closed the pipe. End quietly instead
  // of crashing with a stack trace; a command that had not decided its exit
  // code yet ends like a process killed by SIGPIPE (non-zero), so a pipeline
  // can never turn an unfinished scan into a success.
  process.stdout.on("error", (error: NodeJS.ErrnoException) => {
    if (error.code === "EPIPE") process.exit(process.exitCode ?? 141);
    throw error;
  });
  const argv = process.argv.slice(2);
  const command = argv[0];
  try {
    // `--help` after a command prints the same text. No flag takes a value
    // that starts with a dash, so this cannot swallow an argument.
    if (!command || argv.includes("--help") || argv.includes("-h")) {
      process.stdout.write(USAGE);
      process.exitCode = 0;
      return;
    }
    if (command === "--version" || command === "-V") {
      process.stdout.write(`${TOOL_VERSION}\n`);
      process.exitCode = 0;
      return;
    }
    if (command === "scan") {
      process.exitCode = await runScan(argv.slice(1));
      return;
    }
    if (command === "sbom") {
      process.exitCode = runSbom(argv.slice(1));
      return;
    }
    if (command === "import") {
      process.exitCode = await runImport(argv.slice(1));
      return;
    }
    if (command === "skill") {
      process.exitCode = await runSkill(argv.slice(1));
      return;
    }
    if (command === "baseline") {
      process.exitCode = await runBaselineCommand(argv.slice(1));
      return;
    }
    if (command === "doctor") {
      process.exitCode = await runDoctor(argv.slice(1));
      return;
    }
    if (command === "upload") {
      process.exitCode = await runUploadCommand(argv.slice(1));
      return;
    }
    if (command === "install") {
      process.exitCode = runInstall(argv.slice(1));
      return;
    }
    if (command === "verify-fix") {
      process.exitCode = await runVerifyFixCommand(argv.slice(1));
      return;
    }
    if (command === "fix") {
      process.exitCode = await runFixCommand(argv.slice(1));
      return;
    }
    if (isQueryCommand(command)) {
      process.exitCode = runQueryCommand(command, argv.slice(1));
      return;
    }
    if (command === "mcp") {
      // Only `--base <dir>`; the server parses and rejects anything else.
      await runMcpServer(argv.slice(1));
      return;
    }
    throw new CliError(`unknown command: ${command}`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`code-audit: ${message}\n`);
    if (error instanceof CliError) {
      process.stderr.write(`\n${USAGE}`);
    }
    process.exitCode = 2;
  }
}

void main();
