# Source Code Security Audit Report

> **Candidate results, not reviewed (unverified)**
>
> Deterministic scan produced candidates; review before acting.

## 1. Executive Summary

**12 findings count toward the exit code** (severity ≥ high, confidence ≥ medium); a scan with these thresholds exits 1.

**Findings at confidence ≥ medium**

| Category | Critical | High | Medium | Low | Info | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Code | 4 | 4 | 1 | 0 | 0 | 9 |
| Secrets | 0 | 2 | 0 | 0 | 0 | 2 |
| Configuration / IaC | 0 | 2 | 1 | 1 | 0 | 4 |
| Dependencies (advisories) | 0 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **4** | **8** | **2** | **1** | **0** | **15** |

- Low-confidence candidates (confidence below medium, not counted above): 0
- Review hotspots (dangerous API uses and look-alike dependency names, not counted above): 1

> Counted: active findings (not suppressed, not marked false positive) at confidence ≥ medium. Low-confidence candidates and review hotspots are listed separately and are not part of these numbers.

- **Offline run: the built-in engine checked no dependency for known vulnerabilities (1 dependency file(s) found)**

### Top risks

1. **CRITICAL** · high · Code — Python SQL statement built with string formatting — app/server.py:21
2. **CRITICAL** · high · Code — Python unpickles request data — app/server.py:46
3. **CRITICAL** · high · Code — Request data in a child\_process shell command — web/tools.js:8
4. **CRITICAL** · high · Code — Request data evaluated as JavaScript — web/tools.js:12
5. **HIGH** · high · Secrets — Hardcoded AWS access key — config/prod.env:4
6. **HIGH** · high · Code — Python yaml.load with an unsafe loader — app/server.py:51
7. **HIGH** · high · Configuration / IaC — GitHub Actions script injection — .github/workflows/triage.yml:13
8. **HIGH** · high · Configuration / IaC — Dockerfile executes a remote script with curl \| sh — Dockerfile:4
9. **HIGH** · medium · Secrets — Possible hardcoded password or API key assignment — config/prod.env:3
10. **HIGH** · medium · Code — Hard-coded credential — app/server.py:10

2 more critical/high findings are listed in the sections below.

### Remediation priorities

| Priority | Code, secrets and configuration findings | Vulnerable packages |
| --- | ---: | ---: |
| Immediate (Critical/High) | 12 | 0 |
| This week (Medium) | 2 | 0 |
| This month (Low/Info) | 1 | 0 |

> Confidence reflects how much input control is visible on the matched line; low-confidence API-only hits need manual review.

### Run details

- Target: `examples/demo-app`
- Run ID: `20261207T140827Z-e4e7314e` · Date: 2026-12-07 14:08:27Z
- Range: examples/demo-app
- Tool version: code-audit 0.10.0, Node.js v24.22.1 · Profile: standard · Offline: yes
- Model: No LLM invoked (deterministic engines)

### Review coverage
- Findings: 15 · with a verdict 0 · not reviewed 15 — not reviewed, by rule: `dockerfile-curl-sh` 1, `dockerfile-latest-tag` 1, `dockerfile-no-user` 1, `gha-script-injection` 1, `js-code-injection-request` 1, `js-command-injection-request` 1, `py-flask-debug` 1, `py-hardcoded-secret` 1, +7 more rule(s); Hotspots: 1 · with a verdict 0 · not reviewed 1 — not reviewed, by rule: `py-bind-all` 1

## 2. Findings: code, secrets and configuration

### Python SQL statement built with string formatting — `py-sql-injection`

**CRITICAL** · Code · CWE-89 · A03:2021 · 1 location

**Description**: A value is formatted into the SQL text \(f-string, concatenation, % or .format\(\) in value position\), or the statement comes straight from the request.

**Remediation**: Keep the SQL text constant and pass values as bound parameters \(? / %s placeholders with a parameter tuple\).

**AUD-2026-0001** · app/server.py:21 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
cursor.execute(f"SELECT id, name FROM users WHERE name = '{name}'")
~~~

### Python unpickles request data — `py-insecure-deserialization`

**CRITICAL** · Code · CWE-502 · A08:2021 · 1 location

**Description**: pickle, dill, marshal, jsonpickle, joblib, shelve, pandas.read\_pickle or torch.load deserializes a value read from the request, which lets the sender execute arbitrary code.

**Remediation**: Use JSON or another data-only format for anything that crosses a trust boundary.

**AUD-2026-0002** · app/server.py:46 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
return {"session": str(pickle.loads(request.data))}
~~~

### Request data in a child\_process shell command — `js-command-injection-request`

**CRITICAL** · Code · CWE-78 · A03:2021 · 1 location

**Description**: A request value is part of a shell command: remote command execution.

**Remediation**: Never pass request data to a shell; use execFile/spawn with a fixed program and an argument array, and allowlist values.

**AUD-2026-0003** · web/tools.js:8 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
exec("ping -c 1 " + req.query.host, (error, stdout) =&gt; res.send(stdout));
~~~

### Request data evaluated as JavaScript — `js-code-injection-request`

**CRITICAL** · Code · CWE-95 · A03:2021 · 1 location

**Description**: A request value reaches eval, Function, vm, a string timer or a math evaluator: server-side JavaScript injection \(remote code execution\).

**Remediation**: Parse the value \(Number\(\), JSON.parse\) instead of evaluating it; never run request data as code.

**AUD-2026-0004** · web/tools.js:12 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
res.send(String(eval(req.query.expr)));
~~~

### Hardcoded AWS access key — `secret-aws-access-key`

**HIGH** · Secrets · CWE-798 · A07:2021 · 1 location

**Description**: Possible plaintext credential detected; evidence is redacted in every report.

**Remediation**: Rotate the key in AWS IAM immediately, switch to environment variables or an instance role, and purge the key from Git history.

**AUD-2026-0007** · config/prod.env:4 · Confidence: high · Status: candidate · Engine: builtin-secrets

~~~text
AWS_ACCESS_KEY_ID=AKIA**************TS
~~~

### Python yaml.load with an unsafe loader — `py-yaml-load`

**HIGH** · Code · CWE-502 · A08:2021 · 1 location

**Description**: yaml.load without SafeLoader \(or yaml.unsafe\_load / full\_load\) can construct arbitrary Python objects from the document.

**Remediation**: Use yaml.safe\_load or pass Loader=yaml.SafeLoader.

**AUD-2026-0006** · app/server.py:51 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
return yaml.load(request.data, Loader=yaml.Loader)
~~~

### GitHub Actions script injection — `gha-script-injection`

**HIGH** · Configuration / IaC · CWE-94 · A03:2021 · 1 location

**Description**: An event field that an outside contributor controls \(title, body, branch name, commit message\) is expanded into a run script before the shell parses it, allowing command injection.

**Remediation**: Pass the value through env \(env FOO set to the expression\) and use "$FOO" in the script, so the shell receives it as data.

**References**: https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections

**AUD-2026-0005** · .github/workflows/triage.yml:13 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
echo "New issue: ${{ github.event.issue.title }}"
~~~

### Dockerfile executes a remote script with curl \| sh — `dockerfile-curl-sh`

**HIGH** · Configuration / IaC · CWE-829 · A08:2021 · 1 location

**Description**: A downloaded script is executed without verification, so whoever controls the URL or the network path controls the build.

**Remediation**: Download a pinned version to a file, verify its SHA256, then run it; or vendor the installer.

**AUD-2026-0008** · Dockerfile:4 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
RUN curl -fsSL https://example.com/install.sh | sh
~~~

### Possible hardcoded password or API key assignment — `secret-generic-assignment`

**HIGH** · Secrets · CWE-798 · A07:2021 · 1 location

**Description**: Possible plaintext credential detected; evidence is redacted in every report.

**Remediation**: Move credentials to environment variables or a secrets manager, rotate exposed values, and never commit plaintext credentials.

**AUD-2026-0012** · config/prod.env:3 · Confidence: medium · Status: candidate · Engine: builtin-secrets

~~~text
DB_PASSWORD="Tr*****************9x"
~~~

### Hard-coded credential — `py-hardcoded-secret`

**HIGH** · Code · CWE-798 · A02:2021 · 1 location

**Description**: A literal credential \(a secret key, access key, token or password\) assigned in source lets anyone with the code use it, for example to forge sessions or call the service it belongs to.

**Remediation**: Load the value from the environment or a secret manager, and rotate the committed value.

**AUD-2026-0009** · app/server.py:10 · Confidence: medium · Status: candidate · Engine: builtin-rules

~~~text
app.config["SECRET_KEY"] = "de************************e8"
~~~

### Python subprocess with shell=True and a command computed at runtime — `py-subprocess-shell`

**HIGH** · Code · CWE-78 · A03:2021 · 1 location

**Description**: A command that is not a string literal \(a variable, an f-string, a concatenation, % or .format\(\), or request data\) is run through a shell. Whatever reaches that value is parsed by the shell, so this form is reported even when the statement does not show where the value comes from.

**Remediation**: Pass an argument list and keep shell=False; never build shell strings from untrusted input.

**AUD-2026-0010** · app/server.py:41 · Confidence: medium · Status: candidate · Engine: builtin-rules

~~~text
return subprocess.run(command, shell=True, capture_output=True).stdout
~~~

### Web application run with debug enabled — `py-flask-debug`

**HIGH** · Code · CWE-489 · A05:2021 · 1 location

**Description**: debug=True starts the Werkzeug debugger, which gives anyone who can reach the port an interactive Python console.

**Remediation**: Take the debug flag from the environment, default it to off, and run production behind a WSGI server.

**AUD-2026-0011** · app/server.py:60 · Confidence: medium · Status: candidate · Engine: builtin-rules

~~~text
app.run(host="0.0.0.0", debug=True)
~~~

### Redirect to a URL from the request — `py-open-redirect`

**MEDIUM** · Code · CWE-601 · A01:2021 · 1 location

**Description**: The redirect target is read from the request, so a crafted link can send users to another site \(open redirect\).

**Remediation**: Validate the target against an allowlist or accept only relative paths; use url\_for with a fixed endpoint.

**AUD-2026-0013** · app/server.py:56 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
return redirect(request.args["next"])
~~~

### Dockerfile does not declare a non-root user — `dockerfile-no-user`

**MEDIUM** · Configuration / IaC · CWE-250 · A05:2021 · 1 location

**Description**: No USER instruction and no privilege drop in the entrypoint, so the container process runs as root and a breakout yields root privileges.

**Remediation**: Create a dedicated user and add a USER instruction, for example USER 10001:10001.

**AUD-2026-0014** · Dockerfile:1 · Confidence: medium · Status: candidate · Engine: builtin-rules

~~~text
FROM python:latest
~~~

### Dockerfile uses the :latest base image tag — `dockerfile-latest-tag`

**LOW** · Configuration / IaC · CWE-1104 · A06:2021 · 1 location

**Description**: The latest tag is not reproducible and may pull unaudited changes.

**Remediation**: Pin an explicit version or digest, for example FROM node:22.11.0-bookworm-slim.

**AUD-2026-0015** · Dockerfile:1 · Confidence: high · Status: candidate · Engine: builtin-rules

~~~text
FROM python:latest
~~~

## 3. Dependency Vulnerabilities

> One row per vulnerable package version per lockfile. Dependency vulnerabilities come from lockfiles and OSV.dev; offline mode skips queries. The full per-advisory detail is in findings.json and results.sarif.

No reportable issues found.

## 4. Low-confidence candidates

> Active findings below the confidence threshold (medium). They are not counted in the summary and never affect the exit code at this threshold. `a → b` marks a confidence that the scan lowered. Full detail is in findings.json.

No low-confidence candidates.

## 5. Review hotspots

> These are uses of dangerous APIs and dependency names that look like popular packages, not confirmed vulnerabilities; a host agent or human should review them in context. Details are in the hotspots array of findings.json.

| Severity | Rule ID | Title | Count | Locations |
| --- | --- | --- | ---: | --- |
| low | py-bind-all | Service bound to all interfaces | 1 | app/server.py:60 |

## 6. Suppressed findings

> These findings were suppressed by .code-audit-ignore, an inline code-audit:ignore comment or a VEX statement (not_affected, or fixed in the installed version). They remain in findings.json but are excluded from statistics and the exit code.

None.

## 7. Coverage and Limitations

| Languages | Files | LOC |
| --- | ---: | ---: |
| dockerfile | 1 | 7 |
| javascript | 1 | 16 |
| markdown | 2 | 401 |
| python | 1 | 61 |
| requirements | 1 | 4 |
| yaml | 1 | 14 |

- Scanned files: 8
- Skipped files: 0
- LOC: 508
- Generated lockfiles are used for SCA and high-confidence secret detection only; source rules skip them
- Scanned files in non-production paths: docs 2 — findings in these files have their confidence lowered (shown as `a → b`)

### Enabled engines

| Engine | Status | Detail |
| --- | --- | --- |
| builtin-rules | ok | 630 YAML rules, scanned 7 files |
| builtin-secrets | ok | scanned 8 text files |
| opengrep | disabled | not selected by --engines |
| osv-scanner | disabled | not selected by --engines |
| gitleaks | disabled | not selected by --engines |
| trivy | disabled | not selected by --engines |
| trufflehog | disabled | not selected by --engines |
| typosquat | ok | 3 direct dependency names compared with popular names \(npm 5000, PyPI 5000, crates.io 3000, NuGet 3000, Go 327, Maven 343\), list of 2026-11-28; 0 look-alike\(s\) |
| osv | offline | offline mode; queries skipped |

### Skipped files

No skipped files.

### Warnings

- offline mode: skipped OSV.dev queries \(3 dependencies were not checked for vulnerabilities\)

## 8. Appendix: Rules triggered in this run

> 630 rules were loaded; only the 14 that produced a finding or hotspot are listed. The complete rule list is in results.sarif (tool.driver.rules).

| Rule ID | Title | Severity | Confidence | CWE | Language | Hits |
| --- | --- | --- | --- | --- | --- | ---: |
| dockerfile-no-user | Dockerfile does not declare a non-root user | medium | medium | CWE-250 | dockerfile | 1 |
| dockerfile-curl-sh | Dockerfile executes a remote script with curl \| sh | high | high | CWE-829 | dockerfile | 1 |
| dockerfile-latest-tag | Dockerfile uses the :latest base image tag | low | high | CWE-1104 | dockerfile | 1 |
| gha-script-injection | GitHub Actions script injection | high | high | CWE-94 | yaml | 1 |
| js-command-injection-request | Request data in a child\_process shell command | critical | high | CWE-78 | javascript, typescript | 1 |
| js-code-injection-request | Request data evaluated as JavaScript | critical | high | CWE-95 | javascript, typescript | 1 |
| py-flask-debug | Web application run with debug enabled | high | medium | CWE-489 | python | 1 |
| py-hardcoded-secret | Hard-coded credential | high | medium | CWE-798 | python | 1 |
| py-bind-all | Service bound to all interfaces | low | low | CWE-1327 | python | 1 |
| py-sql-injection | Python SQL statement built with string formatting | critical | high | CWE-89 | python | 1 |
| py-subprocess-shell | Python subprocess with shell=True and a command computed at runtime | high | medium | CWE-78 | python | 1 |
| py-insecure-deserialization | Python unpickles request data | critical | high | CWE-502 | python | 1 |
| py-yaml-load | Python yaml.load with an unsafe loader | high | high | CWE-502 | python | 1 |
| py-open-redirect | Redirect to a URL from the request | medium | high | CWE-601 | python | 1 |

