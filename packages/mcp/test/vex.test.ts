import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { scanProject } from "@s2stech/code-audit-core";
import { createAuditServer } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");
const temp = fs.mkdtempSync(path.join(repoRoot, ".tmp-test-mcp-vex-"));
const project = path.join(temp, "project");
const originalPath = process.env.PATH;
let client: Client;

interface ToolResult {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
}

async function raw(name: string, args: Record<string, unknown>): Promise<ToolResult> {
  return (await client.callTool({ name, arguments: args })) as ToolResult;
}

async function call(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const result = await raw(name, args);
  expect(result.isError, JSON.stringify(result.content).slice(0, 300)).toBeUndefined();
  return JSON.parse(result.content[0]?.text ?? "{}") as Record<string, unknown>;
}

beforeAll(async () => {
  const bin = path.join(temp, "empty-bin");
  fs.mkdirSync(bin, { recursive: true });
  process.env.PATH = bin;
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(path.join(project, "app.py"), "import hashlib\n\n\ndef key(name):\n    return hashlib.md5(name.encode()).hexdigest()\n");
  fs.writeFileSync(
    path.join(project, ".code-audit-ignore"),
    'version: 1\nignore:\n  - paths: ["app.py"]\n    reason: "cache keys only, token=ghp_' + "Ab1Cd2Ef3Gh4".repeat(3) + '"\n',
  );
  fs.writeFileSync(path.join(temp, "outside.json"), "{}");
  const server = createAuditServer({ base: temp });
  client = new Client({ name: "vex-test", version: "0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
});

afterAll(async () => {
  await client.close();
  process.env.PATH = originalPath;
  fs.rmSync(temp, { recursive: true, force: true });
});

describe("MCP and VEX", () => {
  it("refuses a vex path outside the root", async () => {
    const result = await raw("audit_start", { root: project, offline: true, vex: [path.join(temp, "outside.json")] });
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toMatch(/PATH_OUTSIDE_ROOT|outside/);
  });

  it("audit_findings shows why a finding is suppressed (source, origin, wrapped redacted reason)", async () => {
    const started = await call("audit_start", { root: project, offline: true, engines: ["builtin"] });
    for (let attempt = 0; attempt < 400; attempt += 1) {
      const status = await call("audit_status", { run_id: started.run_id, root: project });
      if (status.phase !== "running") break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const page = await call("audit_findings", { run_id: started.run_id, root: project, status: "suppressed" });
    const items = page.items as Array<{ status: string; suppression?: { source: string; origin: string; justification: string } }>;
    expect(items.length).toBeGreaterThan(0);
    const item = items[0];
    expect(item?.suppression?.source).toBe("ignore-file");
    expect(item?.suppression?.origin).toBe("unknown");
    expect(item?.suppression?.justification).toMatch(/UNTRUSTED_REPOSITORY_CONTENT/);
    expect(item?.suppression?.justification).toMatch(/cache keys only/);
    expect(item?.suppression?.justification).not.toMatch(/Ab1Cd2Ef3Gh4Ab1Cd2/);
  });

  // 0.6.1 B1: a verdict on a VEX-suppressed advisory keeps the suppression.
  it("audit_verdict on a repository-VEX-suppressed advisory keeps it suppressed; confirmed overrides it", async () => {
    const root = path.join(temp, "vex-project");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } }));
    fs.writeFileSync(
      path.join(root, "package-lock.json"),
      JSON.stringify({
        name: "demo",
        lockfileVersion: 3,
        packages: { "": { name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } }, "node_modules/lodash": { version: "4.17.20" } },
      }),
    );
    fs.writeFileSync(
      path.join(root, "vex.json"),
      JSON.stringify({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/1",
        author: "test",
        timestamp: "2026-11-29T09:00:00Z",
        version: 1,
        statements: [
          {
            vulnerability: { name: "CVE-2021-23337" },
            products: [{ "@id": "pkg:npm/lodash@4.17.20" }],
            status: "not_affected",
            justification: "vulnerable_code_not_in_execute_path",
            impact_statement: "template() is never called.",
          },
        ],
      }),
    );
    const advisory = { id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"] };
    const result = await scanProject({
      root,
      engines: ["builtin"],
      formats: ["md", "json"],
      now: () => new Date("2026-11-29T12:00:00Z"),
      http: {
        async postJson(_url: string, body: unknown) {
          const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
          return { results: queries.map((query) => ({ vulns: query.package.name === "lodash" ? [{ id: advisory.id }] : [] })) };
        },
        async getJson() {
          return {
            ...advisory,
            summary: "advisory for lodash",
            severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" }],
            affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "99.0.0" }] }] }],
          };
        },
      },
    });
    const target = result.findings.find((finding) => finding.status === "suppressed");
    expect(target?.suppression?.source).toBe("vex");
    const id = target?.id as string;

    const verdict = await call("audit_verdict", {
      run_id: result.runId,
      root,
      finding: id,
      status: "false_positive",
      reviewer: "agent",
      rationale: "The VEX claim holds: no source file calls template(); checked package-lock.json:1 and every source file.",
    });
    expect(verdict.status).toBe("false_positive");
    expect((verdict.notices as string[]).join("\n")).toMatch(/suppressed by a VEX statement of the audited repository \(vex\.json\).*the suppression, which stays/);
    const page = await call("audit_findings", { run_id: result.runId, root, status: "suppressed" });
    const items = page.items as Array<{ id: string; status: string; suppression?: { source: string; origin: string; overridden_by_review?: boolean } }>;
    expect(items.find((item) => item.id === id)).toMatchObject({ status: "suppressed", suppression: { source: "vex", origin: "repository" } });
    const summary = await call("audit_report", { run_id: result.runId, root, format: "summary" });
    expect(String(summary.text)).toMatch(/"suppressed":\{"total":1,"ignoreFile":0,"inline":0,"vex":1\}/);
    expect(String(summary.text)).toMatch(/"vex":\{"suppressed":1,"fromRepository":1,"atFailOn":1\}/);
    const md = await raw("audit_report", { run_id: result.runId, root, format: "md" });
    expect(md.content[0]?.text).toMatch(/VEX documents from the audited repository suppressed 1 dependency finding/);
    expect(md.content[0]?.text).toMatch(/1 suppressed \(ignore file 0, inline comments 0, VEX statements 1\) · 0 marked false positive/);

    const confirmed = await call("audit_verdict", {
      run_id: result.runId,
      root,
      finding: id,
      status: "confirmed",
      reviewer: "agent",
      rationale: "On a second look src/render.js:3 passes request data to _.template, so the VEX claim is wrong.",
    });
    expect(confirmed.status).toBe("confirmed");
    expect((confirmed.notices as string[]).join("\n")).toMatch(/overrides the suppression: it counts again/);
    const all = await call("audit_findings", { run_id: result.runId, root, kind: "finding" });
    const item = (all.items as Array<{ id: string; status: string; suppression?: { overridden_by_review?: boolean } }>).find((entry) => entry.id === id);
    expect(item).toMatchObject({ status: "confirmed", suppression: { overridden_by_review: true } });
    const blind = await call("audit_findings", { run_id: result.runId, root, kind: "finding", blind: true });
    const blindItem = (blind.items as Array<{ id: string; status: string; suppression?: { overridden_by_review?: boolean } }>).find((entry) => entry.id === id);
    expect(blindItem?.status).toBe("suppressed");
    expect(blindItem?.suppression?.overridden_by_review).toBeUndefined();
    const after = String((await call("audit_report", { run_id: result.runId, root, format: "summary" })).text);
    expect(after).toMatch(/"overriddenFromRepository":1/);
    expect(after).toContain(`"suppressionOverridden":{"total":1,"ids":["${id}"]}`);
    const mdAfter = (await raw("audit_report", { run_id: result.runId, root, format: "md" })).content[0]?.text ?? "";
    expect(mdAfter).toMatch(/VEX documents from the audited repository suppressed 1 dependency finding/);
    expect(mdAfter).toMatch(/a confirmed review overrode the suppression of 1 finding/);
  });
  it("audit_verdict without status says the field is missing (0.6.1 host re-run N2)", async () => {
    const missing = await raw("audit_verdict", { run_id: "20260101T000000Z-00000000", root: project, finding: "AUD-2026-0001", rationale: "x" });
    expect(missing.isError).toBe(true);
    expect(missing.content[0]?.text).toMatch(/status is required: pass one of confirmed, likely, needs_review, false_positive, proof_gap/);
    expect(missing.content[0]?.text).not.toMatch(/Invalid option/);
    const wrong = await raw("audit_verdict", { run_id: "20260101T000000Z-00000000", root: project, finding: "AUD-2026-0001", status: "true_positive", rationale: "x" });
    expect(wrong.isError).toBe(true);
    expect(wrong.content[0]?.text).toMatch(/status must be one of confirmed, likely, needs_review, false_positive, proof_gap/);
  });
});
